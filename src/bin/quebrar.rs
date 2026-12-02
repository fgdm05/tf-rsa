use std::{env, path::Path, process};

use rsa::ataques::{quebrar, Metodo};
use rsa::{ChavePublica};

fn main() {

    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("uso: quebrar <chave_publica> <forca|rho>");
        return;
    }

    let pub_key = ChavePublica::carregar(Path::new(&args[1])).unwrap_or_else(|e| {
        eprintln!("erro ao ler chave: {e}");
        process::exit(1);
    });

    let metodo = match args[2].as_str() {
        "forca" => Metodo::ForcaBruta,
        "rho" => Metodo::PollardRho,
        outro => {
            eprintln!("método desconhecido: {outro} (use 'forca' ou 'rho')");
            process::exit(1);
        }
    };

    println!("Quebrando n de {} bits com {:?}...", pub_key.n.bits(), metodo);
    let r = quebrar(&pub_key, metodo).unwrap_or_else(|| {
        eprintln!("falha: n não pôde ser fatorado");
        process::exit(1);
    });

    println!("p = {}", r.p);
    println!("q = {}", r.q);
    println!("d = {}", r.chave.d);
    println!("tempo de fatoração: {:.3?}", r.tempo);

    r.chave
        .salvar(Path::new("chave_privada_quebrada.txt"))
        .expect("erro ao salvar chave recuperada");

}