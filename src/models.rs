use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone)]
pub enum TipoEvento {
    FalhaLogin,
    SucessoLogin,
}

#[derive(Debug, Clone)]
pub struct LogEvento {
    pub timestamp: String,
    pub user: String,
    pub ip: String,
    pub tipo: TipoEvento,
}

#[derive(Debug, Serialize, PartialEq)]
pub enum Severity {
    Médio,
    Crítico,
}

#[derive(Debug, Serialize)]
pub struct Alerta {
    pub severity: Severity,
    pub tipo_alerta: String,
    pub mitre: String,
    pub source_ip: String,
    pub details: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub total_alerts: usize,
    pub critical_alerts: usize,
    pub ips_suspeitos: Vec<String>,
    pub alertas: Vec<Alerta>,
}

impl fmt::Display for Alerta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{:?}] {} ({}) | IP: {} | {}",
            self.severity, self.tipo_alerta, self.mitre, self.source_ip, self.details
        )
    }
}
