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
