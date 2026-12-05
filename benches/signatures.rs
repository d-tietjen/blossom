use std::hint::black_box;

use blossom::{Keypair, SecKey, Signature, verify_batch};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

fn signatures(c: &mut Criterion) {
    let key = Keypair::from_secret(SecKey([42; 32]));
    let signer = key.signer();
    let mut group = c.benchmark_group("signatures");
    for size in [32, 512] {
        let messages: Vec<_> = (0..64u8).map(|seed| vec![seed; size]).collect();
        let signatures: Vec<_> = messages
            .iter()
            .map(|message| signer.sign(message))
            .collect();
        if size == 32 {
            println!(
                "encoded_signature_bytes={} encoded_identity_bytes={}",
                borsh::object_length(&signatures[0]).unwrap(),
                borsh::object_length(&key.public).unwrap()
            );
        }
        group.throughput(Throughput::Elements(1));
        group.bench_function(BenchmarkId::new("sign_cached", size), |b| {
            let mut inputs = messages.iter().cycle();
            b.iter(|| signer.sign(black_box(inputs.next().unwrap())));
        });
        group.bench_function(BenchmarkId::new("sign_from_seed", size), |b| {
            let mut inputs = messages.iter().cycle();
            b.iter(|| Signature::sign(black_box(inputs.next().unwrap()), black_box(&key.secret)));
        });
        group.bench_function(BenchmarkId::new("verify", size), |b| {
            let mut inputs = messages.iter().zip(&signatures).cycle();
            b.iter(|| {
                let (message, signature) = inputs.next().unwrap();
                black_box(signature)
                    .verify(black_box(message), black_box(&key.public))
                    .unwrap();
            });
        });
    }

    #[cfg(feature = "post-quantum")]
    let batch_sizes = [6, 36, 144];
    #[cfg(not(feature = "post-quantum"))]
    let batch_sizes = [6, 36];

    for size in batch_sizes {
        let keys = (1..=size).map(|i| Keypair::from_secret(SecKey([i; 32])));
        let inputs: Vec<_> = (1..=size).map(|i| [i; 32]).collect();
        let messages: Vec<_> = inputs.iter().map(|input| &input[..]).collect();
        let (public_keys, signatures): (Vec<_>, Vec<_>) = keys
            .zip(&messages)
            .map(|(key, message)| (key.public, key.signer().sign(message)))
            .unzip();
        group.throughput(Throughput::Elements(size.into()));
        group.bench_function(BenchmarkId::new("verify_batch", size), |b| {
            b.iter(|| {
                verify_batch(
                    black_box(&messages),
                    black_box(&signatures),
                    black_box(&public_keys),
                )
                .unwrap();
            });
        });
    }
    group.finish();
}
criterion_group!(benches, signatures);
criterion_main!(benches);
