mod detector;
mod models;
mod parser;
mod reporter;

use std::process;

fn main() {
    let log_path = "data/auth.log";
    let output_path = "relatorio_soc.json";
    let threshold = 5;

    let events = match parser::parse_log_file(log_path) {
        Ok(ev) => ev,
        Err(err) => {
            eprintln!("Erro ao ler o arquivo de log '{}': {}", log_path, err);
            process::exit(1);
        }
    };

    let report = detector::analyze_events(&events, threshold);

    if let Err(err) = reporter::save_and_print_report(&report, output_path) {
        eprintln!("Erro ao salvar relatório: {}", err);
        process::exit(1);
    }
}
