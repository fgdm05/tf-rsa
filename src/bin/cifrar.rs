use std::{env, fs, path::Path, process};
use rsa::{cifrar_dados, ChavePublica};

fn main() {

    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!("uso: cifrar <chave_publica> <arquivo_entrada> <arquivo_saida>");
        return;
    }

    let chave = ChavePublica::carregar(Path::new(&args[1])).unwrap_or_else(|e| {
        eprintln!("erro ao ler chave: {e}");
        process::exit(1);
    });

    let dados = fs::read(&args[2]).unwrap_or_else(|e| {
        eprintln!("erro ao ler {}: {e}", args[2]);
        process::exit(1);
    });

    let cifrado = cifrar_dados(&dados, &chave);
    fs::write(&args[3], cifrado).unwrap_or_else(|e| {
        eprintln!("erro ao gravar {}: {e}", args[3]);
        process::exit(1);
    });

    println!("{} bytes cifrados -> {}", dados.len(), args[3]);
}