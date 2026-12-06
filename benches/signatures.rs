use std::hint::black_box;
#[cfg(feature = "post-quantum")]
use std::{
    sync::{Arc, Barrier},
    time::Instant,
};

#[cfg(feature = "post-quantum")]
use aws_lc_rs::signature::{ML_DSA_65, ParsedPublicKey};
use blossom::{Keypair, SecKey, Signature, verify_batch};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

fn signatures(c: &mut Criterion) {
    #[cfg(feature = "post-quantum")]
    if placement_mode() {
        return;
    }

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

// Fixed-workload mode for external CPU-affinity and AWS-LC dispatch studies.
// Unlike the Criterion cases above, setup and key parsing are outside the timer.
#[cfg(feature = "post-quantum")]
fn placement_mode() -> bool {
    if std::env::var_os("BLOSSOM_SIGNATURE_PLACEMENT").is_none() {
        return false;
    }
    let number = |name: &str, default: usize| -> usize {
        std::env::var(name).ok().map_or(default, |value| {
            value.parse().expect("invalid placement number")
        })
    };
    let key_count = number("BLOSSOM_PLACEMENT_KEYS", 1);
    let workers = number("BLOSSOM_PLACEMENT_WORKERS", 1);
    let batch = number("BLOSSOM_PLACEMENT_BATCH", 769);
    let repetitions = number("BLOSSOM_PLACEMENT_REPETITIONS", 5);
    assert!((1..=batch).contains(&key_count));
    assert!((1..=8).contains(&workers));
    assert!(repetitions > 0 && batch >= workers);
    let parsed = std::env::var("BLOSSOM_PLACEMENT_VERIFY").is_ok_and(|v| v == "parsed");

    let keys: Vec<_> = (0..key_count)
        .map(|index| {
            let mut seed = [0_u8; 32];
            seed[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
            Keypair::from_secret(SecKey(seed))
        })
        .collect();
    let messages: Vec<_> = (0..batch)
        .map(|index| {
            let mut message = [0_u8; 512];
            message[..8].copy_from_slice(&(index as u64).to_le_bytes());
            message
        })
        .collect();
    let signatures: Vec<_> = messages
        .iter()
        .enumerate()
        .map(|(index, message)| keys[index % key_count].signer().sign(message))
        .collect();
    // Full Blossom verification establishes the exact identity binding first.
    for (index, (message, signature)) in messages.iter().zip(&signatures).enumerate() {
        signature
            .verify(message, &keys[index % key_count].public)
            .unwrap();
    }
    let parsed_keys: Vec<_> = if parsed {
        (0..key_count)
            .map(|index| ParsedPublicKey::new(&ML_DSA_65, &signatures[index].0[..1952]).unwrap())
            .collect()
    } else {
        Vec::new()
    };

    println!(
        "placement\tverify={}\tkeys={}\tworkers={}\tbatch={}\trepetitions={}",
        if parsed {
            "parsed_crypto_only"
        } else {
            "blossom_full"
        },
        key_count,
        workers,
        batch,
        repetitions
    );
    for trial in 0..=repetitions {
        let barrier = Arc::new(Barrier::new(workers + 1));
        let elapsed = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for worker in 0..workers {
                let barrier = Arc::clone(&barrier);
                let start = worker * batch / workers;
                let end = (worker + 1) * batch / workers;
                let messages = &messages;
                let signatures = &signatures;
                let keys = &keys;
                let parsed_keys = &parsed_keys;
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    for index in start..end {
                        if parsed {
                            parsed_keys[index % key_count]
                                .verify_sig(
                                    black_box(&messages[index]),
                                    black_box(&signatures[index].0[1952..]),
                                )
                                .unwrap();
                        } else {
                            signatures[index]
                                .verify(
                                    black_box(&messages[index]),
                                    black_box(&keys[index % key_count].public),
                                )
                                .unwrap();
                        }
                    }
                }));
            }
            let start = Instant::now();
            barrier.wait();
            for handle in handles {
                handle.join().unwrap();
            }
            start.elapsed()
        });
        if trial > 0 {
            println!("sample\t{}\t{}", trial, elapsed.as_nanos());
        }
    }
    true
}
criterion_group!(benches, signatures);
criterion_main!(benches);
