//! Proxy DNS local: responde 0.0.0.0 pro que está bloqueado e repassa o resto pro DNS real.

use crate::engine::Engine;
use ezguard_core::dns;
use ezguard_core::domains::WebVerdict;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

/// Repassa a consulta crua pro upstream e devolve a resposta (timeout de 3 s).
pub async fn forward(pkt: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let bind: SocketAddr = if upstream.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().ok()?;
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.send_to(pkt, upstream).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf)).await.ok()?.ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Decide a resposta pra um pacote: `Some(bytes)` pra responder já (bloqueado), `None` = repassar.
pub fn answer_locally(engine: &Engine, pkt: &[u8]) -> Option<Vec<u8>> {
    let q = dns::parse_query(pkt)?;
    let verdict = engine.web_verdict(&q.name);
    engine.record_dns(&q.name, verdict);
    match verdict {
        WebVerdict::Allow => None,
        _ => Some(dns::blocked_response(pkt, &q)),
    }
}

/// Fica servindo num endereço até o socket falhar. Retorna erro se não conseguir abrir a porta.
#[allow(dead_code)]
pub async fn serve(engine: Arc<Engine>, addr: SocketAddr) -> std::io::Result<()> {
    let sock = UdpSocket::bind(addr).await?;
    serve_socket(engine, sock).await
}

/// Atende num socket já aberto (o supervisor abre antes pra saber se a porta estava livre).
pub async fn serve_socket(engine: Arc<Engine>, sock: UdpSocket) -> std::io::Result<()> {
    let addr = sock.local_addr()?;
    let sock = Arc::new(sock);
    crate::elog!("DNS local ouvindo em {addr}");
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            // No Windows, um ICMP "porta inalcançável" de uma resposta anterior aparece como erro
            // no próximo recv (WSAECONNRESET). Ignora e continua.
            Err(_) => continue,
        };
        let pkt = buf[..n].to_vec();
        let engine = engine.clone();
        let sock = sock.clone();
        tokio::spawn(async move {
            if let Some(resp) = answer_locally(&engine, &pkt) {
                let _ = sock.send_to(&resp, from).await;
                return;
            }
            if let Some(resp) = forward(&pkt, engine.upstream()).await {
                let _ = sock.send_to(&resp, from).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_listed_and_forwards_others() {
        // upstream falso que responde ecoando o pacote com o bit QR ligado
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            loop {
                let (n, from) = up.recv_from(&mut b).await.unwrap();
                b[2] |= 0x80;
                up.send_to(&b[..n], from).await.unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::new_for_test(dir.path(), up_addr);
        engine.web.write().unwrap().ads.insert("ads.example.com");
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let probe = UdpSocket::bind(addr).await.unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);
        tokio::spawn(serve(engine.clone(), proxy_addr));
        tokio::time::sleep(Duration::from_millis(100)).await;

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut b = [0u8; 512];

        client.send_to(&query(1, "x.ads.example.com"), proxy_addr).await.unwrap();
        let n = client.recv(&mut b).await.unwrap();
        assert_eq!(&b[n - 4..n], &[0, 0, 0, 0], "bloqueado vira 0.0.0.0");

        let q = query(2, "google.com");
        client.send_to(&q, proxy_addr).await.unwrap();
        let n = client.recv(&mut b).await.unwrap();
        assert_eq!(n, q.len(), "liberado passou pelo upstream");
        assert_eq!(engine.state.lock().unwrap().today.ads, 1);
    }

    fn query(id: u16, name: &str) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for l in name.split('.') {
            p.push(l.len() as u8);
            p.extend_from_slice(l.as_bytes());
        }
        p.extend_from_slice(&[0, 0, 1, 0, 1]);
        p
    }
}
