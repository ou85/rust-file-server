use crate::crypto::{AAD, Algorithm, Cipher, TAG_BYTES};
use serde::Serialize;
use std::hint::black_box;
use std::sync::{
    Barrier,
    atomic::{AtomicU32, Ordering},
};
use std::time::{Duration, Instant};

static WORKER_ID: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Encrypt,
    Decrypt,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    InPlace,
    Copy,
}
impl Operation {
    pub fn name(self) -> &'static str {
        match self {
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
        }
    }
}
impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::InPlace => "in_place",
            Self::Copy => "copy",
        }
    }
}

#[derive(Clone, Copy, Serialize)]
pub struct Scenario {
    #[serde(serialize_with = "algorithm_name")]
    pub algorithm: Algorithm,
    pub operation: Operation,
    pub mode: Mode,
    pub block_bytes: usize,
    pub threads: usize,
}

fn algorithm_name<S: serde::Serializer>(
    algorithm: &Algorithm,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(algorithm.name())
}

#[derive(Serialize)]
pub struct Sample {
    pub bytes: u64,
    pub seconds: f64,
    pub wall_seconds: f64,
    pub mb_s: f64,
    pub mib_s: f64,
    pub cpu_seconds: f64,
    pub cpu_utilization_pct: f64,
    pub peak_rss_kib: i64,
}

struct Block {
    source: Vec<u8>,
    work: Vec<u8>,
    nonce: [u8; 24],
    tag: [u8; TAG_BYTES],
}

struct Worker {
    cipher: Cipher,
    id: u32,
    counter: u64,
    blocks: Vec<Block>,
}

impl Worker {
    fn new(scenario: Scenario, key: &[u8; 32]) -> Result<Self, &'static str> {
        let mut worker = Self {
            cipher: Cipher::new(scenario.algorithm, key),
            id: WORKER_ID
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map_err(|_| "worker nonce IDs exhausted")?,
            counter: 0,
            blocks: Vec::new(),
        };
        let count = ((1024 * 1024) / scenario.block_bytes).clamp(1, 64);
        for index in 0..count {
            let mut source: Vec<u8> = (0..scenario.block_bytes)
                .map(|i| (i.wrapping_mul(31).wrapping_add(index)) as u8)
                .collect();
            let nonce = worker.next_nonce()?;
            let tag = if matches!(scenario.operation, Operation::Decrypt) {
                worker.cipher.encrypt(&nonce, AAD, &mut source)?
            } else {
                [0; TAG_BYTES]
            };
            worker.blocks.push(Block {
                work: source.clone(),
                source,
                nonce,
                tag,
            });
        }
        Ok(worker)
    }

    fn next_nonce(&mut self) -> Result<[u8; 24], &'static str> {
        let mut nonce = [0; 24];
        nonce[..4].copy_from_slice(&self.id.to_be_bytes());
        nonce[4..12].copy_from_slice(&self.counter.to_be_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or("nonce counter exhausted")?;
        Ok(nonce)
    }

    fn run(
        &mut self,
        scenario: Scenario,
        budget: Duration,
    ) -> Result<(u64, Duration, f64), &'static str> {
        let mut bytes = 0;
        let mut elapsed = Duration::ZERO;
        let mut cpu = 0.0;
        while elapsed < budget {
            for index in 0..self.blocks.len() {
                if matches!(scenario.operation, Operation::Encrypt) {
                    self.blocks[index].nonce = self.next_nonce()?;
                } else if matches!(scenario.mode, Mode::InPlace) {
                    let block = &mut self.blocks[index];
                    block.work.copy_from_slice(&block.source);
                }
            }
            let cpu_start = thread_cpu_seconds()?;
            let start = Instant::now();
            for block in &mut self.blocks {
                if matches!(scenario.mode, Mode::Copy) {
                    block.work.copy_from_slice(black_box(&block.source));
                }
                let work = black_box(block.work.as_mut_slice());
                match scenario.operation {
                    Operation::Encrypt => {
                        black_box(self.cipher.encrypt(&block.nonce, AAD, work)?);
                    }
                    Operation::Decrypt => {
                        self.cipher.decrypt(&block.nonce, AAD, work, &block.tag)?
                    }
                }
                black_box(&block.work);
            }
            elapsed += start.elapsed();
            cpu += thread_cpu_seconds()? - cpu_start;
            bytes += (scenario.block_bytes * self.blocks.len()) as u64;
        }
        Ok((bytes, elapsed, cpu))
    }
}

fn thread_cpu_seconds() -> Result<f64, &'static str> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // The kernel writes a timespec to the supplied pointer on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) } != 0 {
        return Err("thread CPU clock unavailable");
    }
    Ok(time.tv_sec as f64 + time.tv_nsec as f64 / 1e9)
}

pub fn measure(
    scenario: Scenario,
    budget: Duration,
    key: &[u8; 32],
) -> Result<Sample, &'static str> {
    let mut workers = (0..scenario.threads)
        .map(|_| Worker::new(scenario, key))
        .collect::<Result<Vec<_>, _>>()?;
    let start = Barrier::new(scenario.threads + 1);
    let (bytes, elapsed, cpu_seconds, wall_seconds) = std::thread::scope(|scope| {
        let workers: Vec<_> = workers
            .iter_mut()
            .map(|worker| {
                let barrier = &start;
                scope.spawn(move || {
                    barrier.wait();
                    worker.run(scenario, budget)
                })
            })
            .collect();
        let wall = Instant::now();
        start.wait();
        let mut totals = (0, Duration::ZERO, 0.0);
        for worker in workers {
            let (bytes, elapsed, cpu) = worker.join().map_err(|_| "worker panicked")??;
            totals.0 += bytes;
            totals.1 = totals.1.max(elapsed);
            totals.2 += cpu;
        }
        Ok::<_, &'static str>((totals.0, totals.1, totals.2, wall.elapsed().as_secs_f64()))
    })?;
    let seconds = elapsed.as_secs_f64();
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // getrusage initializes the output on success. Linux reports ru_maxrss in KiB.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err("peak RSS unavailable");
    }
    let peak_rss_kib = unsafe { usage.assume_init() }.ru_maxrss;
    Ok(Sample {
        bytes,
        seconds,
        wall_seconds,
        cpu_seconds,
        peak_rss_kib,
        mb_s: bytes as f64 / seconds / 1e6,
        mib_s: bytes as f64 / seconds / 1048576.0,
        cpu_utilization_pct: 100.0 * cpu_seconds / seconds,
    })
}
