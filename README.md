# 🛡️ Rust Log Analyzer

Analisador automatizado de logs de autenticação desenvolvido em **Rust**, focado em operações defensivas (**Blue Team / SOC**). A ferramenta processa arquivos de log do OpenSSH (`/var/log/auth.log`), identifica comportamentos suspeitos de autenticação, extrai Indicadores de Comprometimento (IOCs) e gera relatórios estruturados em JSON.

---

## 🎯 Funcionalidades

- **Parsing de alta performance:** Extração de eventos de falha e sucesso de autenticação utilizando expressões regulares (`regex`).
- **Detecção de ameaças mapeada ao MITRE ATT&CK:** Identificação automática de ataques de força bruta, *password spraying* e possíveis comprometimentos de conta.
- **Extração de IOCs:** Consolidação e ordenação automática dos IPs suspeitos para bloqueio em firewall ou enriquecimento em plataformas de Threat Intelligence.
- **Relatório estruturado:** Saída legível no terminal e exportação completa em JSON (`relatorio_soc.json`) pronta para integração com SIEMs ou tickets de incidente.

---

## 🔍 Regras de Detecção

| Detecção | Lógica Aplicada | Severidade | MITRE ATT&CK |
| :--- | :--- | :---: | :---: |
| **Brute Force** | Mesmo IP ultrapassa o limite (`threshold`) de falhas contra menos de 3 usuários distintos. | `Medium` | T1110.001 |
| **Password Spraying** | Mesmo IP ultrapassa o limite de falhas testando 3 ou mais usuários distintos. | `Medium` | T1110.003 |
| **Successful Login After Brute Force** | Um IP previamente classificado como suspeito consegue efetuar um login com sucesso. | `Critical` | T1078 |

---

## 📁 Arquitetura do Projeto

```text
rust-log-analyzer/
├── Cargo.toml           # Dependências (regex, serde, serde_json)
├── data/
│   └── sample_auth.log  # Arquivo de log fictício para testes
└── src/
    ├── main.rs          # Ponto de entrada e tratamento de erros
    ├── models.rs        # Structs, Enums e implementação do trait Display
    ├── parser.rs        # Leitura do arquivo e extração de eventos com Regex
    ├── detector.rs      # Motor de regras de detecção e extração de IOCs
    └── reporter.rs      # Formatação no terminal e exportação em JSON
```

---

## 🚀 Como Executar

### Pré-requisitos
- [Rust e Cargo](https://www.rust-lang.org/tools/install) instalados.

### Passo a passo

1. Clone o repositório:
```bash
git clone https://github.com/SEU-USUARIO/rust-log-analyzer.git
cd rust-log-analyzer
```

2. Execute o analisador com o log de exemplo incluso em `data/sample_auth.log`:
```bash
cargo run
```

### Exemplo de Saída no Terminal

```text
[+] Análise concluída. Relatório salvo em: relatorio_soc.json
    Alertas totais: 3 (Críticos: 1)
    IPs suspeitos: ["185.220.101.4", "45.33.32.156"]

  -> [Medium] Password Spraying (T1110) | IP: 185.220.101.4 | 5 falhas em 4 usuário(s)
  -> [Medium] Brute Force (T1110) | IP: 45.33.32.156 | 5 falhas em 1 usuário(s)
  -> [Critical] Successful Login After Brute Force (T1078) | IP: 185.220.101.4 | Usuário 'deploy' autenticado em Dec 10 14:01:22
```

### Exemplo de Relatório JSON (`relatorio_soc.json`)

```json
{
  "total_alerts": 3,
  "critical_alerts": 1,
  "ips_suspeitos": [
    "185.220.101.4",
    "45.33.32.156"
  ],
  "alertas": [
    {
      "severity": "Critical",
      "alert_type": "Successful Login After Brute Force",
      "mitre": "T1078",
      "source_ip": "185.220.101.4",
      "details": "Usuário 'deploy' autenticado em Dec 10 14:01:22"
    }
  ]
}
```

---

## 🛠️ Tecnologias Utilizadas

- **Rust** (Edition 2021/2024)
- **regex** — Parsing de linhas de log SSH
- **serde / serde_json** — Serialização do relatório de incidentes

---

## 🗺️ Próximos Passos (Roadmap)

- [ ] Suporte a argumentos via linha de comando (`clap`) para definir arquivo de entrada, saída e `threshold`.
- [ ] Análise por janela temporal real (ex: $N$ falhas em menos de 60 segundos).
- [ ] Enriquecimento automático de IPs suspeitos via API do AbuseIPDB.
- [ ] Testes unitários para as regras do motor de detecção (`cargo test`).
- [ ] Suporte a logs de servidores web (Nginx/Apache).

---

## 📄 Licença

Este projeto está sob a licença MIT.
