# EZguard

Antivírus da família EZ, feito em Rust. Roda junto com o Windows Defender e cobre o que ele faz de um jeito chato ou não faz:

- **Vigia de processos**: todo programa que abre é checado por hash (MalwareBazaar + ClamAV), regras YARA (YARA Forge + regras próprias) e heurísticas. Ameaça confirmada é encerrada e vai pra quarentena; coisa só suspeita vira um aviso e quem decide é você.
- **Vigia da inicialização**: avisa na hora quando algo novo tenta iniciar com o Windows (Run/RunOnce, pasta Inicializar, tarefas agendadas, serviços). Desligar usa as mesmas chaves do Gerenciador de Tarefas.
- **Proteção web + bloqueio de anúncios**: DNS local (igual o Safeguard) com URLhaus, HaGeZi e StevenBlack. Funciona em todos os programas.
- **Quarentena**, **scan manual** (arrastar pasta pro app), **modo jogo** e atualização automática.

## Peças

| Pasta | O que é |
|---|---|
| `crates/core` | toda a lógica testável (assinaturas, scanner, DNS, listas, quarentena, protocolo) |
| `crates/service` | serviço do Windows (`EZguard Proteção`, roda como SYSTEM) |
| `app/` | app Tauri, interface em HTML/CSS/JS puro (`app/ui`) |
| `catalog/` | listas de sites que todo EZguard segue (dá pra mudar sem lançar versão nova) |
| `rules/` | regras YARA próprias (tag `ezguard_kill` = pode bloquear sozinho) |

## Regras de ouro

- O DNS original é salvo antes de trocar e volta ao parar/desinstalar. Um DNS público fica de secundário: se o serviço morrer, a internet continua.
- Nada é encerrado por palpite: só assinatura confirmada.
- Só programas instalados na pasta do EZguard podem dar comandos pro serviço.

## Limites conhecidos

- Sem driver de kernel: processos que vivem menos de ~1 s podem passar sem checagem (o arquivo ainda pode ser pego no scan).
- Navegador com "DNS seguro" ligado passa por fora do filtro de sites.
- Instalador sem assinatura digital paga: o SmartScreen avisa na primeira vez.

## Desenvolvimento

```sh
cargo test -p ezguard-core --features yara   # motor
cargo run -p ezguard-service -- run          # serviço no console (no Linux usa TCP 127.0.0.1:47811)
```

Abrir `app/ui/index.html` no navegador mostra a interface com dados de demonstração.

Releases saem sozinhas pelo GitHub Actions a cada push na `main`, com o instalador anexado.
