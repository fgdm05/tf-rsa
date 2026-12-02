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
use std::fs;
use std::io;
use std::path::Path;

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

pub mod ataques;

/// Primeiros primos para filtragem rápida antes do Miller-Rabin
/// (extra) Dá para usar o crivo também
const SMALL_PRIMES: &[u64] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
];

pub fn euclides(a: &BigUint, b: &BigUint) -> (BigUint, BigInt, BigInt) {
    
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

pub fn mod_inverso(e: &BigUint, phi: &BigUint) -> Option<BigUint> {
    let (mdc, u, _) = euclides(e, phi);
    if !mdc.is_one() {
        return None;
    }
    let sig_phi = phi.to_bigint().unwrap();
    let d = ((u % &sig_phi) + &sig_phi) % &sig_phi;
    d.to_biguint()
    // Some(u.rem_euclid(phi as i128) as u128)
}

pub fn eh_primo<R: Rng>(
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

pub fn gerar_primo(bits: u64) -> BigUint {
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

fn ler_dois_inteiros(caminho: &Path) -> io::Result<(BigUint, BigUint)> {
    let texto = fs::read_to_string(caminho)?;
    let mut linhas = texto.lines();
    let mut proximo = || -> io::Result<BigUint> {
        linhas
            .next()
            .and_then(|l| BigUint::parse_bytes(l.trim().as_bytes(), 16))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "arquivo de chave inválido"))
    };
    let a = proximo()?;
    let b = proximo()?;
    Ok((a, b))
}

impl ChavePublica {
    pub fn salvar(&self, caminho: &Path) -> io::Result<()> {
        fs::write(caminho, format!("{}\n{}\n", self.n.to_str_radix(16), self.e.to_str_radix(16)))
    }
    pub fn carregar(caminho: &Path) -> io::Result<Self> {
        let (n, e) = ler_dois_inteiros(caminho)?;
        Ok(Self { n, e })
    }
}

impl ChavePrivada {
    pub fn salvar(&self, caminho: &Path) -> io::Result<()> {
        fs::write(caminho, format!("{}\n{}\n", self.n.to_str_radix(16), self.d.to_str_radix(16)))
    }
    pub fn carregar(caminho: &Path) -> io::Result<Self> {
        let (n, d) = ler_dois_inteiros(caminho)?;
        Ok(Self { n, d })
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

fn tam_bytes(n: &BigUint) -> usize {
    ((n.bits() + 7) / 8) as usize
}

// Completa com zeros à esquerda até `tam` bytes
fn preencher(bytes: Vec<u8>, tam: usize) -> Vec<u8> {
    let mut v = vec![0u8; tam - bytes.len()];
    v.extend(bytes);
    v
}

pub fn cifrar_dados(dados: &Vec<u8>, pub_key: &ChavePublica) -> Vec<u8> {

    let k = tam_bytes(&pub_key.n);
    let bloco = k - 1;

    let mut saida = Vec::with_capacity(8 + dados.len().div_ceil(bloco) * k);
    saida.extend_from_slice(&(dados.len() as u64).to_be_bytes());

    for pedaco in dados.chunks(bloco) {

        let m = BigUint::from_bytes_be(pedaco);

        let c = m.modpow(&pub_key.e, &pub_key.n);

        saida.extend(preencher(c.to_bytes_be(), k));
    }

    saida
}

pub fn decifrar_dados(cifrado: &[u8], chave: &ChavePrivada) -> Result<Vec<u8>, String> {

    let k = tam_bytes(&chave.n);
    let bloco = k - 1;

    if cifrado.len() < 8 { // Cabeçalho tem pelo menos 8 bytes
        return Err("arquivo cifrado curto demais".into());
    }

    let (cabecalho, corpo) = cifrado.split_at(8);
    let total = u64::from_be_bytes(cabecalho.try_into().unwrap()) as usize;

    if corpo.len() % k != 0 {
        return Err("tamanho do arquivo incompatível com esta chave".into());
    }

    let mut saida = Vec::with_capacity(total);
    for (i, pedaco) in corpo.chunks(k).enumerate() {

        let c = BigUint::from_bytes_be(pedaco);
        let m = c.modpow(&chave.d, &chave.n);

        let esperado = bloco.min(total.saturating_sub(i * bloco));
        let bytes = m.to_bytes_be();

        if bytes.len() > esperado {
            return Err("bloco inválido (chave errada?)".into());
        }

        saida.extend(preencher(bytes, esperado));
    }

    if saida.len() != total {
        return Err("tamanho final não confere com o cabeçalho".into());
    }
    
    Ok(saida)
}
