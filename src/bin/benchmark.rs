use std::fs::File;
use std::io::Write;
use std::time::{Duration, Instant};

use rsa::ataques::{quebrar, Metodo};
use rsa::gerar_chaves;

fn main() {
    let e: u64 = 65537;
    let repeticoes = 5; // Média de 5 execuções por tamanho de bit
    let timeout_forca_bruta = Duration::from_secs(10); // Evita travar em chaves grandes

    let tamanhos_bits: Vec<u64> = vec![
        32, 36, 40, 44, 48, 52, 56, 60, 64, 72, 80, 96, 128, 256, 512, 1024,
    ];

    let mut csv = File::create("resultados_benchmark.csv").expect("Erro ao criar CSV");
    writeln!(csv, "bits,tempo_geracao_ms,tempo_forca_bruta_ms,tempo_pollard_rho_ms").unwrap();

    let mut pular_forca = false;
    let mut pular_rho = false;

    for bits in tamanhos_bits {
        let mut soma_geracao = 0.0;
        let mut soma_forca = 0.0;
        let mut count_forca = 0;
        let mut soma_rho = 0.0;
        let mut count_rho = 0;

        println!("Medindo para {} bits...", bits);

        for _ in 0..repeticoes {

            // Medir geração de chaves
            let t0 = Instant::now();
            let (pub_key, _priv_key) = gerar_chaves(bits, e);
            soma_geracao += t0.elapsed().as_secs_f64() * 1000.0;

            // Medir Força Bruta (apenas até 52 bits para não travar)
            if !pular_forca && bits <= 52 {
                if let Some(res) = quebrar(&pub_key, Metodo::ForcaBruta) {
                    let ms = res.tempo.as_secs_f64() * 1000.0;
                    soma_forca += ms;
                    count_forca += 1;
                    if res.tempo > timeout_forca_bruta {
                        pular_forca = true;
                    }
                }
            }

            // Medir Pollard-Rho (apenas até 96 bits)
            if !pular_rho && bits <= 96 {
                if let Some(res) = quebrar(&pub_key, Metodo::PollardRho) {
                    let ms = res.tempo.as_secs_f64() * 1000.0;
                    soma_rho += ms;
                    count_rho += 1;
                    if res.tempo > timeout_forca_bruta {
                        pular_rho = true;
                    }
                }
            }
        }

        let media_geracao = soma_geracao / (repeticoes as f64);
        let str_forca = if count_forca > 0 {
            format!("{:.6}", soma_forca / (count_forca as f64))
        } else {
            String::new()
        };
        let str_rho = if count_rho > 0 {
            format!("{:.6}", soma_rho / (count_rho as f64))
        } else {
            String::new()
        };

        writeln!(csv, "{},{:.6},{},{}", bits, media_geracao, str_forca, str_rho).unwrap();
    }

    println!("Dados salvos em resultados_benchmark.csv");
}