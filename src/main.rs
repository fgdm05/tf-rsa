// Criptografar
// Transforma um inteiro M (msg) em um inteiro C
// C = M^e mod n

// sendo n = pq, onde p e q são números primos, 
// e 'e' é um primo relativo de (p-1)(q-1)
// mdc(e, (p-1)(q-1)) = 1
// Chave pública = (e, n)

// Descriptografar
// Transforma mensagem C na mensagem original M
// M = C^d mod n
// Onde d é o inverso modular de 'e':
// ed === 1 mod ((p-1)(q-1))
// Chave privada = (d, n)


// Primos relativos
// Dois inteiros são chamados de primos relativos se 
// o único inteiro positivo que divide os dois é 1.
// Por exemplo, 49 e 15 são primos relativos.


// Algoritmo de Euclides Estendido
// https://pt.wikipedia.org/wiki/Algoritmo_de_Euclides_estendido

use core::fmt;
use std::env;

// R[k+1] = R[k-1] - R[k](int)(R[k-1]/R[k]) 
/*********************************************
*  Recebe dois inteiros não negativos a e b
* e devolve um vetor cuja primeira posição
* é o mdc(a,b), a segunda posição é o valor u
* e a terceira o valor v tais que
*   a*u + b*v = mdc(a,b)
**********************************************/
use num_bigint::{BigInt, BigUint, RandBigInt, ToBigInt};
use num_integer::Integer;
use num_traits::{One, Zero};
use rand::Rng;


/// Primeiros primos para filtragem rápida antes do Miller-Rabin
/// (extra) Dá para usar o crivo também
const SMALL_PRIMES: &[u64] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
];

fn euclides(a: &BigUint, b: &BigUint) -> (BigUint, BigInt, BigInt) {
    
    let mut r = a.to_bigint().unwrap();
    let mut r1 = b.to_bigint().unwrap();
    let mut u = BigInt::one();
    let mut v = BigInt::zero();
    let mut u1 = BigInt::zero();
    let mut v1 = BigInt::one();

    while !r1.is_zero() {
        let (q, next_r) = r.div_rem(&r1);
        
        let next_u = &u - &q * &u1;
        let next_v = &v - &q * &v1;
        (r, r1) = (r1, next_r);
        (u, u1) = (u1, next_u);
        (v, v1) = (v1, next_v);
    }
    (r.to_biguint().unwrap(), u, v)
}

fn mod_inverso(e: &BigUint, phi: &BigUint) -> Option<BigUint> {
    let (mdc, u, _) = euclides(e, phi);
    if !mdc.is_one() {
        return None;
    }
    let sig_phi = phi.to_bigint().unwrap();
    let d = ((u % &sig_phi) + &sig_phi) % &sig_phi;
    d.to_biguint()
    // Some(u.rem_euclid(phi as i128) as u128)
}

// fn main2() {
//     let (mdc, u, v) = euclides(120, 23);
//     println!("mdc: {mdc}, u: {u}, v: {v}"); 
//     // mdc: 1, u: -9, v: 47 -> 120*(-9) + 23*(47) = 1

//     // e = 23, phi(n) = 120 -> d = 47
//     if let Some(d) = mod_inverso(23, 120) {
//         println!("d = {d}"); // 47
//     }
// }

fn eh_primo<R: Rng>(
    n: &BigUint, rodadas: usize, rng: &mut R) 
    -> bool {
    let um = BigUint::ONE;
    let dois = &um + &um;

    if *n <= um {
        return false;
    }
    if *n <= dois || *n == BigUint::from(3u32) {
        return true;
    }
    if n.is_even() {
        return false;
    }

    // filtrar com primos pequenos
    for &p in SMALL_PRIMES {
        let bp = BigUint::from(p);
        if *n == bp {
            return true;
        }
        if (n % &bp).is_zero() {
            return false;
        }
    }

    // Miller-rabin
    let par = n - &um;
    let s = par.trailing_zeros().unwrap_or(0);
    let d = &par >> s;

    let limite = n - &dois;
    'w: for _ in 0..rodadas {
        let a = rng.gen_biguint_range(&dois, &limite);
        let mut x = a.modpow(&d, n);

        if x == um || x == par {
            continue 'w;
        }
        for _ in 1..s {
            x = x.modpow(&dois, n);
            if x == par {
                continue 'w;
            }
            if x == um {
                return false;
            }
        }
        return false;
    }
    true
}

fn gerar_primo(bits: u64) -> BigUint {
    assert!(bits >= 16, "Tamanho recomendado mínimo é 16 bits");
    let mut rng = rand::thread_rng();

    loop {
        let mut e = rng.gen_biguint(bits - 1);

        // liga o bit mais significativo pra gerar um número grande
        // liga o bit menos significativo pra ser ímpar
        e.set_bit(bits - 1, true);
        e.set_bit(0, true);

        if eh_primo(&e, 40, &mut rng) {
            return e;
        }
    }
}

pub struct ChavePublica {
    pub n: BigUint,
    pub e: BigUint,
}

pub struct ChavePrivada {
    pub n: BigUint,
    pub d: BigUint,
}

impl fmt::Display for ChavePublica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Chave Publica (\n\tn: {} \n\te: {}\n)", self.n, self.e)
    }
}

impl fmt::Display for ChavePrivada {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Chave Privada (\n\tn: {} \n\td: {}\n)", self.n, self.d)
    }
}

pub fn gerar_chaves(bits: u64, e: u64) -> (ChavePublica, ChavePrivada) {
    let e = BigUint::from(e);
    let um = BigUint::one();
    let bits_chaves = bits / 2;
    loop {
        let p = gerar_primo(bits_chaves);
        let q = gerar_primo(bits_chaves);

        if p == q {
            continue;
        }

        let n = &p * &q;
        let phi = (&p - &um) * (&q - &um);

        if let Some(d) = mod_inverso(&e, &phi) {
            let chave_pub = ChavePublica {n: n.clone(), e};
            let chave_priv = ChavePrivada {n: n.clone(), d};
            return (chave_pub, chave_priv);
        }
    }
}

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

/// Parâmetros (bits, e)
fn main() {
    let args: Vec<String> = env::args().collect();
    let (bits, e) = match validar_entrada(&args) {
        Ok(x) => x,
        Err(s) => {
            eprint!("{s}");
            return;
        }
    };
    
    let (pub_key, priv_key) = gerar_chaves(bits, e);

    let msg = BigUint::from(123456789u64);
    let cifrado = msg.modpow(&pub_key.e, &pub_key.n);
    let decifrado = cifrado.modpow(&priv_key.d, &priv_key.n);

    assert_eq!(msg, decifrado);
    println!("Chave pública:    {}", pub_key);
    println!("Chave privada:    {}", priv_key);
    println!("Original:         {}", msg);
    println!("Cifrado:          {}", cifrado);
    println!("Decifrado:        {}", decifrado);
}
