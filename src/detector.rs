use crate::models::{Alerta, LogEvento, Report, Severity, TipoEvento};
use std::collections::{HashMap, HashSet};

pub fn analyze_events(events: &[LogEvento], threshold: usize) -> Report {
    let mut failures_by_ip: HashMap<String, usize> = HashMap::new();
    let mut users_by_ip: HashMap<String, HashSet<String>> = HashMap::new();
    let mut success_events: Vec<&LogEvento> = Vec::new();

    for ev in events {
        match ev.tipo {
            TipoEvento::FalhaLogin => {
                *failures_by_ip.entry(ev.ip.clone()).or_insert(0) += 1;
                users_by_ip
                    .entry(ev.ip.clone())
                    .or_default()
                    .insert(ev.user.clone());
            }
            TipoEvento::SucessoLogin => {
                success_events.push(ev);
            }
        }
    }

    let mut alerts = Vec::new();
    let mut suspicious_ips: HashSet<String> = HashSet::new();

    // Regra 1: Força Bruta / Password Spraying
    for (ip, count) in &failures_by_ip {
        if *count >= threshold {
            suspicious_ips.insert(ip.clone());
            let unique_users = users_by_ip.get(ip).map_or(0, |s| s.len());
            let attack_type = if unique_users >= 3 {
                "Password Spraying"
            } else {
                "Brute Force"
            };

            alerts.push(Alerta {
                severity: Severity::Médio,
                tipo_alerta: attack_type.to_string(),
                mitre: "T1110".to_string(),
                source_ip: ip.clone(),
                details: format!("{} falhas em {} usuário(s)", count, unique_users),
            });
        }
    }

    // Regra 2: Sucesso após falhas (Crítico)
    for ev in success_events {
        if suspicious_ips.contains(&ev.ip) {
            alerts.push(Alerta {
                severity: Severity::Crítico,
                tipo_alerta: "Successful Login After Brute Force".to_string(),
                mitre: "T1078".to_string(),
                source_ip: ev.ip.clone(),
                details: format!("Usuário '{}' autenticado em {}", ev.user, ev.timestamp),
            });
        }
    }

    let mut critical_alerts = 0;
    for alert in &alerts {
        if alert.severity == Severity::Crítico {
            critical_alerts += 1;
        }
    }

    let mut ioc_list: Vec<String> = Vec::new();
    for ip in suspicious_ips {
        ioc_list.push(ip);
    }
    ioc_list.sort();

    Report {
        total_alerts: alerts.len(),
        critical_alerts,
        ips_suspeitos: ioc_list,
        alertas: alerts,
    }
}
