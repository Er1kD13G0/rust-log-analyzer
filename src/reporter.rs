use crate::models::Report;
use std::error::Error;
use std::fs;

pub fn save_and_print_report(report: &Report, output_path: &str) -> Result<(), Box<dyn Error>> {
    let json = serde_json::to_string_pretty(report)?;
    fs::write(output_path, json)?;

    println!(
        "\n[+] Análise concluída. Relatório salvo em: {}",
        output_path
    );
    println!(
        "    Alertas totais: {} (Críticos: {})",
        report.total_alerts, report.critical_alerts
    );
    println!("    IPs suspeitos: {:?}\n", report.ips_suspeitos);

    for alert in &report.alertas {
        println!("  -> {}", alert);
    }

    Ok(())
}
