# Laboratório HTTP/DNS — Redes de Computadores

Projeto acadêmico do tema 4.1, **Captura e Filtragem de Tráfego de Aplicação (HTTP/DNS)**. A demonstração gera consultas DNS em UDP/53 e requisições HTTP GET/POST em TCP/80 entre duas máquinas conhecidas. O inventário ativo é uma ferramenta auxiliar e não é pré-requisito da demonstração.

Use o projeto somente em loopback, máquinas próprias ou laboratório expressamente autorizado. Nenhum comando deste repositório altera firewall, permissões ou configuração de rede automaticamente.

## Arquitetura

- `src/server_http.py`: implementação Flask canônica, importável e testada; usa `127.0.0.1:8080` por padrão.
- `lab/server_http.py`: entrada conveniente para a apresentação; reutiliza `src.server_http` e seleciona `0.0.0.0:80`.
- `lab/server_dns.py`: servidor autoritativo mínimo para `demo.lab.`, parametrizado por CLI.
- `lab/client_demo.py`: cliente DNS/HTTP que aceita somente um IPv4 explícito da máquina B.
- `src/sniffer.py`: captura ou leitura de PCAP, limitada por quantidade/duração, com filtros HTTP TCP/80 e DNS UDP/53.
- `tools/netprobe.py`: inventário ativo opcional, limitado a 16 endereços, 256 portas por host e 30 segundos globais.
- `diagnostico.py`: verificações locais somente leitura.

Não existem dois servidores HTTP independentes: o arquivo de `lab/` é somente um wrapper da implementação de `src/`. Assim, endpoints, limites e erros são iguais nos testes e na demonstração.

## Instalação reproduzível

É obrigatório usar CPython 3.11 ou superior. As dependências diretas estão fixadas em `requirements.txt`; o conjunto completo validado está em `requirements-lock.txt`, incluindo `MarkupSafe` e `charset-normalizer`.

### Windows (PowerShell)

```powershell
.\setup.ps1
.\.venv\Scripts\python.exe diagnostico.py
```

Se já existir uma `.venv` corrompida ou criada com Python 3.10, o setup para antes de instalar. Para recriá-la conscientemente:

```powershell
.\setup.ps1 -Recreate
```

Não é necessário ativar o ambiente; os comandos podem chamar seu interpretador diretamente.

### Linux (sh/bash)

```sh
chmod +x setup.sh
./setup.sh
.venv/bin/python diagnostico.py
```

Para recriar um ambiente incompatível:

```sh
./setup.sh --recreate
```

Em algumas distribuições, instale antes o pacote que fornece `venv`. A instalação Python não instala Npcap, libpcap nem Wireshark.

## Diagnóstico

`diagnostico.py` informa:

- versão e caminho do Python;
- importação das cinco dependências diretas;
- estado detectável do Npcap no Windows ou da libpcap no Linux;
- interfaces expostas pelo Scapy;
- possibilidade de bind local em TCP/80 e UDP/53;
- pré-requisitos de HTTP, DNS, cliente, sniffer e inventário.

Uma porta pode estar indisponível por conflito ou permissão. O script apenas informa o problema; não abre firewall, eleva privilégios ou encerra processos.

## Testes automatizados

Windows:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m compileall -q src lab tools tests diagnostico.py
.\.venv\Scripts\python.exe -m pip check
git diff --check
```

Linux:

```sh
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m compileall -q src lab tools tests diagnostico.py
.venv/bin/python -m pip check
git diff --check
```

Os testes de integração usam pacotes sintéticos, PCAP temporário, endereços reservados para documentação e mocks. Eles não enviam sondagens para a rede.

Validação executada em 30/11/2026: instalação limpa no Windows com CPython 3.11.7, `pip check` sem dependências quebradas e **25 testes aprovados**. A máquina de validação não possui provedor libpcap/Npcap disponível; por isso captura ao vivo e envio de pacotes brutos não foram testados.

## Demonstração em duas máquinas autorizadas

Defina previamente `IP_A`, `IP_B` e a interface de B. Não use descoberta automática para escolher o alvo.

### Máquina B — servidores

Windows, em dois terminais:

```powershell
.\.venv\Scripts\python.exe lab/server_http.py
.\.venv\Scripts\python.exe lab/server_dns.py --bind IP_B
```

Linux:

```sh
.venv/bin/python lab/server_http.py
.venv/bin/python lab/server_dns.py --bind IP_B
```

TCP/80 e UDP/53 podem exigir privilégio ou configuração administrativa. Como ensaio em loopback sem portas privilegiadas, use diretamente:

```sh
python -m src.server_http --host 127.0.0.1 --port 8080
python lab/server_dns.py --bind 127.0.0.1 --port 5353
python lab/client_demo.py --server 127.0.0.1 --dns-port 5353 --http-port 8080
```

### Captura

Na máquina B, selecione no Wireshark a interface que contém `IP_B`, inicie a captura e use os filtros de exibição:

```text
http && tcp.port == 80
dns && udp.port == 53
ip.addr == IP_A && ip.addr == IP_B
```

O sniffer do projeto é opcional e independente do inventário:

```sh
python tools/netprobe.py
# escolha 2: Captura HTTP/DNS
```

Ele mantém limites de 1–1000 pacotes e 1–300 segundos; os padrões são 20 pacotes e 30 segundos.

### Máquina A — cliente

```sh
python lab/client_demo.py --server IP_B
```

O cliente consulta `demo.lab.`, exige que a resposta aponte para o mesmo `IP_B`, envia GET `/` e POST JSON `/echo` e usa timeout de 3 segundos. Timeout, recusa, reset de conexão (`WinError 10054`), resposta DNS inválida e serviço indisponível terminam com mensagem curta e código diferente de zero.

Encerre cliente e servidores com `Ctrl+C`. Não é necessário executar o inventário antes ou durante a demonstração.

## Inventário ativo opcional

```sh
python tools/netprobe.py
# escolha 1: Inventário limitado
```

Antes de enviar qualquer pacote, a entrada é validada:

- somente IPv4;
- no máximo 16 endereços utilizáveis (por exemplo, uma `/28` tem 14);
- timeout por rodada maior que zero e no máximo 5 segundos;
- no máximo 256 portas em ordem válida;
- prazo global de 30 segundos.

Uma `/27` ou maior é recusada antes das chamadas de rede. `Ctrl+C`, cancelamento interno e prazo global produzem mensagem explícita. O cache ARP pode preencher o MAC de um host já confirmado por ICMP, mas nunca é usado sozinho para declarar que um host está online.

## Problemas comuns

| Sintoma | Ação |
|---|---|
| `ModuleNotFoundError: src.netprobe` | O caminho correto é `from tools import netprobe`; execute testes a partir da raiz. |
| `No module named scapy` | Use o Python da `.venv` criado pelo setup, não o Python global. |
| `.venv` usa Python 3.10 | Execute o setup com a opção explícita de recriação. |
| `No libpcap provider available` | Instale/valide Npcap no Windows ou libpcap no Linux; rode `diagnostico.py`. Leitura de PCAP pode funcionar sem captura ao vivo. |
| `MarkupSafe`/`charset-normalizer` incompatível | Recrie `.venv` a partir de `requirements-lock.txt`; não misture instalação global. |
| TCP/80 ou UDP/53 indisponível | Identifique conflito/permissão com o responsável; para ensaio local use 8080/5353. |
| DNS timeout/reset | Confirme IP_B, bind UDP/53, firewall autorizado e serviço; o cliente não procura outros hosts. |
| Captura vazia | Confirme interface, Npcap/libpcap, privilégios e gere o tráfego depois de iniciar a captura. |

## Roteiro dos cinco requisitos acadêmicos

1. **Captura ao vivo:** iniciar Wireshark ou o modo 2 do NetProbe na interface de B e registrar limites/duração.
2. **HTTP:** executar o cliente e mostrar GET, POST e respostas filtrados por `http && tcp.port == 80`.
3. **DNS:** mostrar pergunta e resposta de `demo.lab.` filtradas por `dns && udp.port == 53`, correlacionando o Transaction ID.
4. **Cabeçalhos:** em um pacote de cada protocolo, identificar IPv4 de origem/destino, TTL, TCP/UDP e portas de origem/destino.
5. **Aplicação:** apontar método, caminho, Host, status e JSON no HTTP; nome, tipo A, código e resposta no DNS.

Registre captura, data, máquinas, interface e responsável. Testes automatizados comprovam parsing e limites; não substituem a captura real A ↔ B.

## Limitações e validações físicas pendentes

- Npcap/libpcap e permissões variam conforme o sistema e não são instalados pelo setup.
- Bind real em TCP/80 e UDP/53 não foi executado nesta refatoração.
- Comunicação entre duas máquinas, firewall institucional, interface correta e captura Wireshark exigem validação no laboratório autorizado.
- `src/sniffer.py` faz reconstrução HTTP didática baseada em sequência/`Content-Length`; não é um analisador TCP completo.
- Ausência de resposta ICMP/ARP/TCP não prova que um equipamento está desligado ou uma porta está fechada.

Mais detalhes de preparação e registro estão em [docs/preparacao-ambiente.md](docs/preparacao-ambiente.md), [docs/topologia.md](docs/topologia.md) e [docs/matriz-testes.md](docs/matriz-testes.md).
