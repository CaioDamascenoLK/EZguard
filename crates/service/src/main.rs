//! EZguard: serviço de proteção.
//!
//! ```text
//! ezguard-service install      instala e inicia o serviço do Windows
//! ezguard-service uninstall    para, devolve o DNS original e remove o serviço
//! ezguard-service stop         só para o serviço (usado pelo instalador ao atualizar)
//! ezguard-service restore-dns  devolve o DNS original na hora (botão de emergência)
//! ezguard-service run          roda no console (desenvolvimento)
//! ```

mod dnsconfig;
mod dnsproxy;
mod engine;
mod pipe;
mod procmon;
mod startupmon;
mod updater;
mod util;

use engine::Engine;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub const SERVICE_NAME: &str = "EZguard";

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let code = match arg.as_str() {
        "install" => winsvc::install(),
        "uninstall" => winsvc::uninstall(),
        "stop" => winsvc::stop(),
        "restore-dns" => {
            let engine = Engine::new(util::data_dir());
            dnsconfig::restore(&engine);
            Ok(())
        }
        "run" => {
            std::env::set_var("EZGUARD_CONSOLE", "1");
            run_blocking(async {
                let _ = tokio::signal::ctrl_c().await;
            });
            Ok(())
        }
        "service" => winsvc::dispatch(),
        _ => {
            eprintln!("uso: ezguard-service install | uninstall | stop | restore-dns | run");
            Ok(())
        }
    };
    if let Err(e) = code {
        elog!("erro: {e}");
        eprintln!("erro: {e}");
        std::process::exit(1);
    }
}

/// Liga tudo e espera `shutdown` terminar; aí desliga com cuidado (DNS volta ao normal).
pub fn run_blocking<F: Future<Output = ()>>(shutdown: F) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let engine = Engine::new(util::data_dir());
        elog!("EZguard {} iniciando", env!("CARGO_PKG_VERSION"));

        {
            let e = engine.clone();
            std::thread::spawn(move || procmon::run(e));
        }
        {
            let e = engine.clone();
            std::thread::spawn(move || startupmon::watch(e));
        }
        tokio::spawn(dns_supervisor(engine.clone()));
        tokio::spawn(updater::run(engine.clone()));
        tokio::spawn(pipe::serve(engine.clone()));
        {
            let e = engine.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    let e2 = e.clone();
                    let _ = tokio::task::spawn_blocking(move || e2.flush()).await;
                }
            });
        }

        shutdown.await;
        elog!("EZguard parando");
        let e = engine.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if e.state.lock().unwrap().dns_hijacked {
                dnsconfig::restore(&e);
            }
            e.save_now();
        })
        .await;
    });
    rt.shutdown_timeout(Duration::from_secs(2));
}

/// Mantém o DNS local de pé e as placas apontadas pra ele (ou devolve, se a proteção web desligar).
async fn dns_supervisor(engine: Arc<Engine>) {
    let v4: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let v6: SocketAddr = "[::1]:53".parse().unwrap();
    let mut running = false;
    let mut with_v6 = false;
    loop {
        let want = engine.state.lock().unwrap().web_protection;
        if want && !running {
            match tokio::net::UdpSocket::bind(v4).await {
                Ok(sock) => {
                    tokio::spawn(dnsproxy::serve_socket(engine.clone(), sock));
                    if let Ok(s6) = tokio::net::UdpSocket::bind(v6).await {
                        tokio::spawn(dnsproxy::serve_socket(engine.clone(), s6));
                        with_v6 = true;
                    }
                    running = true;
                    engine.dns_active.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    elog!("porta 53 ocupada ({e}); proteção web fica desligada por enquanto");
                    if engine.state.lock().unwrap().dns_hijacked {
                        let e2 = engine.clone();
                        let _ = tokio::task::spawn_blocking(move || dnsconfig::restore(&e2)).await;
                    }
                }
            }
        }
        if running {
            let e2 = engine.clone();
            if want {
                let _ = tokio::task::spawn_blocking(move || dnsconfig::hijack(&e2, with_v6)).await;
            } else if engine.state.lock().unwrap().dns_hijacked {
                // o proxy continua ouvindo (deixa tudo passar), mas as placas voltam ao normal
                let _ = tokio::task::spawn_blocking(move || dnsconfig::restore(&e2)).await;
            }
        }
        engine.emit(ezguard_core::ipc::Event::StatsChanged);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            _ = engine.dns_kick.notified() => {}
        }
    }
}

#[cfg(windows)]
mod winsvc {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
        ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
        ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    type R = Result<(), String>;

    fn e2s(e: windows_service::Error) -> String {
        format!("{e:?}")
    }

    define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch() -> R {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(e2s)
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            elog!("serviço falhou: {e}");
        }
    }

    fn status(state: ServiceState) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        }
    }

    fn run_service() -> R {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let handler = move |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let h = service_control_handler::register(SERVICE_NAME, handler).map_err(e2s)?;
        h.set_service_status(status(ServiceState::Running)).map_err(e2s)?;
        run_blocking(async move {
            let _ = tokio::task::spawn_blocking(move || rx.recv()).await;
        });
        h.set_service_status(status(ServiceState::Stopped)).map_err(e2s)?;
        Ok(())
    }

    fn info() -> Result<ServiceInfo, String> {
        Ok(ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from("EZguard Proteção"),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: std::env::current_exe().map_err(|e| e.to_string())?,
            launch_arguments: vec![OsString::from("service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        })
    }

    pub fn install() -> R {
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
            .map_err(e2s)?;
        let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;
        let svc = match m.open_service(SERVICE_NAME, access) {
            Ok(s) => {
                stop_and_wait(&s);
                s.change_config(&info()?).map_err(e2s)?;
                s
            }
            Err(_) => m.create_service(&info()?, access).map_err(e2s)?,
        };
        let _ = svc.set_description("Antivírus EZguard: vigia processos, inicialização e bloqueia sites perigosos e anúncios.");
        let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) };
        let _ = svc.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart.clone(), restart.clone(), restart]),
        });
        svc.start(&[] as &[&OsStr]).map_err(e2s)?;
        println!("EZguard instalado e iniciado");
        Ok(())
    }

    fn stop_and_wait(s: &windows_service::service::Service) {
        if let Ok(st) = s.query_status() {
            if st.current_state != ServiceState::Stopped {
                let _ = s.stop();
                for _ in 0..60 {
                    std::thread::sleep(Duration::from_millis(250));
                    match s.query_status() {
                        Ok(st) if st.current_state == ServiceState::Stopped => break,
                        Err(_) => break,
                        _ => {}
                    }
                }
            }
        }
    }

    pub fn stop() -> R {
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(e2s)?;
        if let Ok(s) = m.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) {
            stop_and_wait(&s);
        }
        Ok(())
    }

    pub fn uninstall() -> R {
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(e2s)?;
        if let Ok(s) = m.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE) {
            stop_and_wait(&s);
            let _ = s.delete();
        }
        // garante o DNS normal mesmo se o serviço não conseguiu restaurar sozinho
        let engine = Engine::new(util::data_dir());
        dnsconfig::restore(&engine);
        println!("EZguard removido");
        Ok(())
    }
}

#[cfg(not(windows))]
mod winsvc {
    type R = Result<(), String>;
    pub fn install() -> R {
        Err("serviço só existe no Windows; use `run`".into())
    }
    pub fn uninstall() -> R {
        install()
    }
    pub fn stop() -> R {
        install()
    }
    pub fn dispatch() -> R {
        install()
    }
}
