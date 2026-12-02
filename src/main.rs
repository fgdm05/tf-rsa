use std::env;
use std::path::Path;
use rsa::gerar_chaves;

// fn main2() {
//     let (mdc, u, v) = euclides(120, 23);
//     println!("mdc: {mdc}, u: {u}, v: {v}"); 
//     // mdc: 1, u: -9, v: 47 -> 120*(-9) + 23*(47) = 1

//     // e = 23, phi(n) = 120 -> d = 47
//     if let Some(d) = mod_inverso(23, 120) {
//         println!("d = {d}"); // 47
//     }
// }

fn validar_entrada(args: &Vec<String>) -> Result<(u64, u64), String> {
    if args.len() < 3 {
        return Err(String::from("rsa <bits> <e>\nexemplo: rsa 1024 65537\n"))
    }
    let bits: u64 = args[1].parse()
        .map_err(|_| String::from("bits deve ser um inteiro positivo válido"))?;

    (bits >= 16)
        .then_some(())
        .ok_or_else(|| String::from("bits deve ser no mínimo 16"))?;

    let e: u64 = args[2].parse()
        .map_err(|_| String::from("e deve ser um inteiro positivo válido"))?;

    (e >= 3 && e % 2 == 1)
        .then_some(())
        .ok_or_else(|| String::from("e deve ser um número ímpar maior ou igual a 3"))?;
    Ok((bits, e))
}

// /// Parâmetros (bits, e)
// fn main() {
//     let args: Vec<String> = env::args().collect();
//     let (bits, e) = match validar_entrada(&args) {
//         Ok(x) => x,
//         Err(s) => {
//             eprint!("{s}");
//             return;
//         }
//     };
    
//     let (pub_key, priv_key) = gerar_chaves(bits, e);

//     let msg = BigUint::from(123456789u64);
//     let cifrado = msg.modpow(&pub_key.e, &pub_key.n);
//     let decifrado = cifrado.modpow(&priv_key.d, &priv_key.n);

//     assert_eq!(msg, decifrado);
//     println!("Chave pública:    {}", pub_key);
//     println!("Chave privada:    {}", priv_key);
//     println!("Original:         {}", msg);
//     println!("Cifrado:          {}", cifrado);
//     println!("Decifrado:        {}", decifrado);
// }

fn main() {
    let args: Vec<String> = env::args().collect();
    let (bits, e) = match validar_entrada(&args) {
        Ok(x) => x,
        Err(s) => { eprint!("{s}"); return; }
    };

    let (pub_key, priv_key) = gerar_chaves(bits, e);
    pub_key.salvar(Path::new("chave_publica.txt")).expect("erro ao salvar chave pública");
    priv_key.salvar(Path::new("chave_privada.txt")).expect("erro ao salvar chave privada");
    println!("{pub_key}\n{priv_key}");
}