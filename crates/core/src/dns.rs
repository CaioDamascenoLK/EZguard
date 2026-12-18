//! O mínimo de DNS que o proxy precisa: ler a pergunta de uma consulta e montar a resposta de
//! bloqueio (0.0.0.0 / ::).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    /// Fim da seção de pergunta (onde começa a resposta).
    question_end: usize,
}

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

/// Lê a primeira pergunta de um pacote de consulta DNS. `None` se truncado/inválido.
pub fn parse_query(pkt: &[u8]) -> Option<Query> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let is_response = pkt[2] & 0x80 != 0;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if is_response || qdcount == 0 {
        return None;
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *pkt.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None; // compressão não aparece em perguntas de consulta
        }
        let label = pkt.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
        if pos > 255 + 12 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*pkt.get(pos)?, *pkt.get(pos + 1)?]);
    let _qclass = u16::from_be_bytes([*pkt.get(pos + 2)?, *pkt.get(pos + 3)?]);
    Some(Query {
        id,
        name: labels.join("."),
        qtype,
        question_end: pos + 4,
    })
}

/// Monta a resposta de bloqueio para `req`: A → 0.0.0.0, AAAA → ::, outros tipos → NOERROR vazio.
pub fn blocked_response(req: &[u8], q: &Query) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + 28);
    out.extend_from_slice(&req[..2]); // id
    // QR=1, opcode copiado, AA=0, TC=0, RD copiado | RA=1, RCODE=0
    out.push(0x80 | (req[2] & 0x79));
    out.push(0x80);
    out.extend_from_slice(&[0, 1]); // QDCOUNT
    let rdata: &[u8] = match q.qtype {
        TYPE_A => &[0, 0, 0, 0],
        TYPE_AAAA => &[0; 16],
        _ => &[],
    };
    let ancount: u16 = if rdata.is_empty() { 0 } else { 1 };
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    out.extend_from_slice(&req[12..q.question_end]);
    if ancount == 1 {
        out.extend_from_slice(&[0xC0, 0x0C]); // ponteiro pro nome da pergunta
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]); // IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60 s
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

#[cfg(test)]
pub(crate) fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.') {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&[0, 1]);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_query_lowercase() {
        let p = build_query(0xBEEF, "Ads.Example.com", TYPE_A);
        let q = parse_query(&p).unwrap();
        assert_eq!(q.id, 0xBEEF);
        assert_eq!(q.name, "ads.example.com");
        assert_eq!(q.qtype, TYPE_A);
    }

    #[test]
    fn blocked_a_answer_is_zero() {
        let p = build_query(7, "ads.example.com", TYPE_A);
        let q = parse_query(&p).unwrap();
        let r = blocked_response(&p, &q);
        assert_eq!(&r[..2], &[0, 7]);
        assert!(r[2] & 0x80 != 0, "flag QR");
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "ANCOUNT");
        assert_eq!(&r[r.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn blocked_aaaa_and_other_types() {
        let p = build_query(1, "x.com", TYPE_AAAA);
        let r = blocked_response(&p, &parse_query(&p).unwrap());
        assert_eq!(&r[r.len() - 16..], &[0u8; 16]);
        let p = build_query(1, "x.com", 16); // TXT
        let r = blocked_response(&p, &parse_query(&p).unwrap());
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
    }

    #[test]
    fn truncated_is_none() {
        let p = build_query(1, "ads.example.com", TYPE_A);
        assert!(parse_query(&p[..p.len() - 3]).is_none());
        assert!(parse_query(&p[..5]).is_none());
    }
}
