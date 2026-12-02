use std::{env, fs, path::Path, process};
use rsa::{decifrar_dados, ChavePrivada};

fn main() {

    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!("uso: decifrar <chave_privada> <arquivo_cifrado> <arquivo_saida>");
        return;
    }

    let chave = ChavePrivada::carregar(Path::new(&args[1])).unwrap_or_else(|e| {
        eprintln!("erro ao ler chave: {e}");
        process::exit(1);
    });

    let cifrado = fs::read(&args[2]).unwrap_or_else(|e| {
        eprintln!("erro ao ler {}: {e}", args[2]);
        process::exit(1);
    });

    let dados = decifrar_dados(&cifrado, &chave).unwrap_or_else(|e| {
        eprintln!("erro ao decifrar: {e}");
        process::exit(1);
    });

    fs::write(&args[3], &dados).unwrap_or_else(|e| {
        eprintln!("erro ao gravar {}: {e}", args[3]);
        process::exit(1);
    });

    println!("{} bytes decifrados -> {}", dados.len(), args[3]);
}