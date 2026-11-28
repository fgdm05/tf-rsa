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

// R[k+1] = R[k-1] - R[k](int)(R[k-1]/R[k]) 
/*********************************************
*  Recebe dois inteiros não negativos a e b
* e devolve um vetor cuja primeira posição
* é o mdc(a,b), a segunda posição é o valor u
* e a terceira o valor v tais que
*   a*u + b*v = mdc(a,b)
**********************************************/
fn euclides(a: u128, b: u128) -> (u128, i128, i128) {
    
    let mut r= a as i128;
    let mut r1 = b as i128;
    let mut u = 1_i128;
    let mut v = 0_i128;
    let mut u1 = 0_i128;
    let mut v1 = 0_i128;

    let mut q: i128;
    while r1 != 0 {
        q = r / r1;
        
        (r, r1) = (r1, r - q * r1);
        (u, u1) = (u1, u - q * u1);
        (v, v1) = (v1, v - q * v1);
    }
    (r as u128, u, v)
}

fn mod_inverso(e: u128, phi: u128) -> Option<u128> {
    let (mdc, u, _) = euclides(e, phi);
    if mdc != 1 {
        return None;
    }
    
    Some(u.rem_euclid(phi as i128) as u128)
}

fn main() {
    let (mdc, u, v) = euclides(120, 23);
    println!("mdc: {mdc}, u: {u}, v: {v}"); 
    // mdc: 1, u: -9, v: 47 -> 120*(-9) + 23*(47) = 1

    // e = 23, phi(n) = 120 -> d = 47
    if let Some(d) = mod_inverso(23, 120) {
        println!("d = {d}"); // 47
    }
}
