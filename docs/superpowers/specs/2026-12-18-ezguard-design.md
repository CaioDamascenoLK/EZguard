# EZguard: design

Data: 2026-12-18

## Por quê
O Caio quer um antivírus próprio pro PC com Windows, o mais perto possível do "nível Kaspersky".
Ele entra na família EZ (EZhost, EZmysql, EZbot), mas com uma interface bem mais bonita que a dos outros.
Além de vigiar ameaças, ele também bloqueia anúncios no PC inteiro, igual o Safeguard faz no celular.

## Objetivos
- Vigiar **processos**: todo programa que abre é checado (hash contra bases de malware + regras YARA).
- Vigiar **inicialização**: avisar na hora quando algo novo entra pra iniciar com o Windows
  (chaves Run/RunOnce, pasta Inicializar, tarefas agendadas, serviços novos) e deixar remover com um clique.
- Bloquear **links e sites** perigosos (phishing, malware) e **anúncios/rastreadores** no PC inteiro, por DNS.
- **Quarentena**: arquivo detectado vai pra uma pasta trancada, com opção de restaurar ou apagar.
- **Scan manual** de arquivo/pasta (botão direito ou arrastar pro app).
- Assinaturas que se atualizam sozinhas, sem o Caio fazer nada.
- Interface linda, animada, que dá vontade de abrir.

## Fora do escopo (v1)
- Driver de kernel (precisa de certificado EV + assinatura da Microsoft).
- Substituir o Windows Defender ou aparecer como antivírus oficial na Segurança do Windows
  (precisa de parceria com a Microsoft). O EZguard roda junto com o Defender.
- Motor completo do ClamAV (assinaturas por padrão de bytes). Na v1 usamos só os hashes do ClamAV;
  o motor completo pode entrar depois como módulo opcional.
- Remover anúncios servidos pelo mesmo domínio do conteúdo (YouTube etc.): impossível por DNS.
- Linux e macOS.

## Anti-objetivos (falhou mesmo se "funcionar")
- **Quebrar a internet**: se o EZguard travar, fechar ou for desinstalado, o DNS do Windows tem que voltar ao normal.
- **Matar programa legítimo** por palpite. Só bloqueia/mata automático com assinatura confirmada;
  suspeita por heurística vira aviso, quem decide é o Caio.
- **Deixar o PC lento ou atrapalhar jogo** (lição do MorcegoCam): o serviço tem que ser leve e
  baixar a prioridade dos scans pesados.
- Mandar arquivos ou dados do PC pra fora. Só baixa listas e assinaturas.

## Abordagens consideradas
1. **Serviço em Rust + app em Tauri** (escolhida pelo Caio): serviço do Windows leve vigia tudo
   em segundo plano, a interface é HTML/CSS/JS puro dentro do Tauri, livre pra ser bonita.
   Custo: duas peças conversando (named pipe).
2. Tudo em Rust nativo (egui/iced): mais leve, mas bem mais difícil deixar lindo.
3. Um executável só, sem serviço: mais simples, mas fechar o app desliga a proteção.

## Como funciona

### Peças
- **ezguard-core** (biblioteca Rust): banco de assinaturas, scanner (hash + YARA-X), quarentena,
  filtro de domínios, leitura do catálogo de listas. Toda a lógica testável fica aqui.
- **ezguard-service** (serviço do Windows, roda como SYSTEM): monitores + proxy DNS + atualizador.
- **ezguard-app** (Tauri): interface + ícone na bandeja + notificações. Fala com o serviço por named pipe.

### Processos
- O serviço recebe evento de processo novo (ETW ou WMI `Win32_ProcessStartTrace`).
- Calcula o SHA-256 do executável (com cache por caminho + data de modificação, pra não re-hashear).
- Hash na base ou regra YARA forte bateu → mata o processo, manda o arquivo pra quarentena, notifica.
- Heurística (sem assinatura digital rodando de `%TEMP%`/`AppData`, extensão dupla tipo `.pdf.exe`,
  script ofuscado) → só notificação "isso parece suspeito", com botões Permitir / Quarentena.

### Inicialização
- Observa chaves Run/RunOnce (HKLM e HKCU), pastas Inicializar, tarefas agendadas e serviços.
- Entrada nova → notificação "X quer iniciar com o Windows" com Permitir / Remover.
  O alvo da entrada também passa pelo scanner.
- Tela com tudo que inicia com o Windows, ligar/desligar cada item.

### Links, sites e anúncios (DNS, igual o Safeguard)
- Proxy DNS local em 127.0.0.1. O serviço troca o DNS das placas de rede pra ele e guarda o original.
- Ao parar (ou na desinstalação), restaura o DNS original. Se o proxy cair, um watchdog restaura.
- Domínio na lista (ou domínio pai) e fora da lista de liberados → responde 0.0.0.0; senão, repassa
  pro DNS real (padrão 1.1.1.1).
- Catálogo no mesmo formato do Safeguard (`catalog/catalog.txt` no repo), com listas:
  - Ameaças (ligadas): URLhaus, HaGeZi TIF Mini.
  - Anúncios (ligadas): StevenBlack, HaGeZi Pro.
- Se o download falha, mantém a última lista boa.
- Limite conhecido: navegador com "DNS seguro" (DoH) ligado na mão passa por fora. A tela avisa.

### Assinaturas
- MalwareBazaar (hashes SHA-256 recentes), hashes do ClamAV (main/daily: `.hdb`/`.hsb`),
  regras YARA da comunidade compiladas com YARA-X.
- Atualiza ao iniciar e a cada 6 horas.

## Telas (Tauri)
- **Início**: escudo grande animado com o estado (protegido / atenção), contadores do dia
  (ameaças bloqueadas, sites bloqueados, anúncios bloqueados), botão de scan rápido.
- **Scan**: escolher/arrastar pasta, progresso animado, resultado.
- **Inicialização**: lista do que inicia com o Windows, com interruptores.
- **Proteção web**: listas ligadas/desligadas, registro de domínios bloqueados, liberar com um clique.
- **Quarentena**: restaurar ou apagar.
- **Ajustes**: iniciar com o Windows, modo jogo (silencia avisos e adia scans), atualizar agora.
- Ícone na bandeja + notificações do Windows.

## Decidido pelo Caio
- Nome **EZguard**, família EZ, repositório `CaioDamascenoLK/EZguard`.
- Foco em processos/inicialização e links/sites, mais bloqueio de anúncios igual o Safeguard.
- Rust + Tauri, serviço separado do app.
- Assinaturas de bases públicas + ClamAV.
- Interface muito mais bonita que os outros EZ.
- Releases automáticas pelo GitHub Actions com o instalador do Windows anexado.

## Decidido por mim (pode mudar)
- Hashes do ClamAV na v1, motor completo depois.
- Mata/quarentena automática só com assinatura; heurística só avisa.
- DNS upstream 1.1.1.1; atualização de assinaturas a cada 6h.
- Modo jogo nos Ajustes.
- Instalador NSIS gerado pelo Tauri, instala o serviço junto.
- Visual: tema escuro, cor própria (verde-esmeralda/ciano de "protegido"), vidro fosco, animações suaves.
  A gente refina vendo mockup.

## Fica pro construtor
- ETW ou WMI pra eventos de processo; formato do protocolo no named pipe; estrutura de pastas;
  onde ficam as bases (`%ProgramData%\EZguard`); detalhes do parser DNS.
