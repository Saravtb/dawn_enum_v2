# recon.sh — orquestrador de enumeração para labs/CTF

Script Bash que automatiza a fase de reconhecimento contra um único host,
encadeando ferramentas padrão (nmap, gobuster, nikto, enum4linux-ng,
smbclient, rpcclient, smbmap, scripts NSE de MySQL) e organizando todas as
saídas com timestamp.

Pensado para os serviços mais comuns em máquinas de laboratório: **HTTP
(Apache), SMB (Samba) e MySQL/MariaDB**.

## Por que este script

A maioria dos scripts de recon trava quando uma ferramenta enrosca (o
`enum4linux -a`, por exemplo, costuma pendurar no RID cycling) e perde tudo
que viria depois. Este resolve isso com três decisões de engenharia:

- **Timeout em toda etapa** — três faixas (rápida/média/longa). Nada trava
  indefinidamente; ao estourar, salva a saída parcial e segue.
- **Resumível (idempotente)** — pula etapas cujo arquivo de saída já existe
  e tem conteúdo. Dá pra retomar uma coleta interrompida apontando para a
  mesma pasta.
- **Tolerante a falhas** — a falha, timeout ou ausência de uma ferramenta
  não derruba as demais.

Ao final, lista os artefatos gerados e destaca os arquivos vazios (etapas
sem resultado).

## Uso

```bash
sudo bash recon.sh <IP_DO_ALVO>           # modo full (default)
sudo bash recon.sh 10.10.10.10

MODE=quick sudo bash recon.sh <IP>        # pula full-port scan e nikto
OUT=./enum_existente sudo bash recon.sh <IP>   # retoma uma pasta de coleta
```

## Dependências

Kali/Parrot já trazem a maioria:

```
nmap curl gobuster nikto whatweb enum4linux-ng
smbclient rpcclient smbmap nmblookup mariadb-client
```

O script detecta a ausência de cada uma e avisa como instalar.

## Estrutura da saída

Cada execução cria uma pasta `enum_<ip>_<timestamp>/` contendo:

| Arquivo | Conteúdo |
|---|---|
| `00_log.txt` | Log mestre com timestamps |
| `01_nmap_*` | Versões, scripts NSE, vuln e full-port |
| `02_*` | HTTP: headers, probe de caminhos, whatweb, nikto, gobuster |
| `03_*` | SMB: netbios, enum4linux, shares, rpcclient, smbmap |
| `04_mysql_*` | MySQL/MariaDB: scripts NSE e teste de credenciais padrão |
| `05_cve_*` | Correlação de CVEs por versão detectada |

## Aviso legal

Use **apenas** em sistemas próprios ou com autorização explícita por escrito
(labs, CTFs, pentests contratados). Enumerar sistemas de terceiros sem
permissão é ilegal na maioria das jurisdições.

## Licença

MIT.
