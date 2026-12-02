use std::{ops::{Div, Mul, Rem}, time::{Duration, Instant}};

use num_bigint::{BigUint, RandBigInt, ToBigInt};
use num_iter::range_step_inclusive;
use num_integer::{Integer, gcd, sqrt};
use num_traits::{One, Zero};

use crate::{ChavePrivada, ChavePublica, eh_primo, mod_inverso};

#[derive(Clone, Copy, Debug)]
pub enum Metodo {
    ForcaBruta,
    PollardRho,
}

pub struct Resultado {
    pub p: BigUint,
    pub q: BigUint,
    pub chave: ChavePrivada,
    pub tempo: Duration, // Tempo gasto só na fatoração (não inclui o cálculo de d)
}

fn forca_bruta(n: &BigUint) -> Option<BigUint> {

    if *n < BigUint::from(2u32) {
        return None;
    }

    if n.is_even() {
        return Some(BigUint::from(2u32));
    }

    for i in range_step_inclusive(BigUint::from(3u32), n.sqrt(), BigUint::from(2u32)) {

        if n % &i == BigUint::zero() {
            return Some(i.clone());
        }
    }

    None
}

fn pollard_rho(n: &BigUint) -> Option<BigUint> {
    
    let um = BigUint::one();
    let dois = &um + &um;

    if *n < BigUint::from(4u32) {
        return None;
    }
    if n.is_even() {
        return Some(dois);
    }

    let mut rng = rand::thread_rng();

    for _ in 0..100 {

        let c = rng.gen_biguint_range(&um, n);
        let g = |x: &BigUint| (x * x + &c) % n; // proposto no livro Algoritmos do Cormen

        let mut x = rng.gen_biguint_range(&dois, n);
        let mut y = x.clone();
        let mut d = um.clone();
        let mut i: u64 = 1;
        let mut k: u64 = 2;

        while d.is_one() {
            x = g(&x);
            let diff = if x > y { &x - &y } else { &y - &x };
            d = diff.gcd(n);

            i += 1;
            if i == k {
                y = x.clone();
                k *= 2;
            }
        }

        if d != *n {
            return Some(d);
        }
    }

    None
}

fn obter_chave_privada(pub_key: &ChavePublica,  p: &BigUint) -> Option<(BigUint, ChavePrivada)> {

    let um = BigUint::one();
    let n = pub_key.n.clone();

    let q = (&n).div(p);

    if p.mul(&q) != pub_key.n {
        return None;
    }

    let phi = (p - &um) * (&q - &um);
    let d = mod_inverso(&pub_key.e, &phi)?;

    Some((q, ChavePrivada { n: n, d }))
}

pub fn quebrar(pub_key: &ChavePublica, metodo: Metodo) -> Option<Resultado> {
    
    let inicio = Instant::now();

    let p = match metodo {
        Metodo::ForcaBruta => forca_bruta(&pub_key.n),
        Metodo::PollardRho => pollard_rho(&pub_key.n),
    }?;

    let tempo = inicio.elapsed();

    let (q, chave) = obter_chave_privada(pub_key, &p)?;

    Some(Resultado { p, q, chave, tempo })
}
