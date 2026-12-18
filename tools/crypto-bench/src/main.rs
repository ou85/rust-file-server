mod crypto;
mod measure;

use crypto::Algorithm;
use measure::{Mode, Operation, Scenario};
use serde::Serialize;
use std::{
    error::Error,
    fs,
    io::{BufWriter, Read, Write},
    path::PathBuf,
    time::Duration,
};

const SIZES_KIB: [usize; 7] = [4, 64, 256, 1024, 4096, 8192, 16384];
const HELP: &str = "Usage: rfs-crypto-bench quick|standard|custom [options]
  --seconds N       measured seconds per worker and repeat
  --warmup N        warmup seconds per worker and scenario
  --repeats N       at least 3
  --algorithms LIST comma-separated aes-256-gcm,chacha20-poly1305,xchacha20-poly1305 (custom)
  --sizes-kib LIST  comma-separated values from 4,64,256,1024,4096,8192,16384 (custom)
  --threads LIST    comma-separated values from 1,2,4 (custom)
  --output PATH     filename prefix for CSV and JSON (default: crypto-bench)";

#[derive(Serialize)]
struct Options {
    preset: String,
    seconds: f64,
    warmup: f64,
    repeats: usize,
    algorithms: Vec<&'static str>,
    sizes_kib: Vec<usize>,
    threads: Vec<usize>,
    output: PathBuf,
}

fn selection<T: Copy + Eq>(
    value: &str,
    choices: &[T],
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Vec<T>, String> {
    let mut result = Vec::new();
    for part in value.split(',') {
        let item = parse(part)
            .filter(|item| choices.contains(item))
            .ok_or_else(|| format!("Unsupported selection: {part}"))?;
        if result.contains(&item) {
            return Err(format!("Duplicate selection: {part}"));
        }
        result.push(item);
    }
    Ok(result)
}

impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, Box<dyn Error>> {
        let preset = args.next().unwrap_or_else(|| "quick".into());
        let quick = preset == "quick";
        if !matches!(preset.as_str(), "quick" | "standard" | "custom") {
            return Err(format!("Unknown preset: {preset}").into());
        }
        let mut options = Self {
            preset,
            seconds: if quick { 0.05 } else { 1.0 },
            warmup: if quick { 0.025 } else { 0.25 },
            repeats: 3,
            algorithms: Algorithm::ALL.map(Algorithm::name).to_vec(),
            sizes_kib: if quick {
                vec![4, 1024]
            } else {
                SIZES_KIB.to_vec()
            },
            threads: if quick { vec![1] } else { vec![1, 2, 4] },
            output: "crypto-bench".into(),
        };
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("Missing value for {flag}"))?;
            let custom = options.preset == "custom";
            match flag.as_str() {
                "--seconds" => options.seconds = value.parse()?,
                "--warmup" => options.warmup = value.parse()?,
                "--repeats" => options.repeats = value.parse()?,
                "--output" => options.output = value.into(),
                "--algorithms" if custom => {
                    options.algorithms =
                        selection(&value, &Algorithm::ALL.map(Algorithm::name), |part| {
                            Algorithm::ALL
                                .iter()
                                .map(|a| a.name())
                                .find(|name| *name == part)
                        })?;
                }
                "--sizes-kib" if custom => {
                    options.sizes_kib = selection(&value, &SIZES_KIB, |part| part.parse().ok())?
                }
                "--threads" if custom => {
                    options.threads = selection(&value, &[1, 2, 4], |part| part.parse().ok())?
                }
                _ => return Err(format!("Unknown option for {}: {flag}", options.preset).into()),
            }
        }
        if !(0.001..=3600.0).contains(&options.seconds)
            || !(0.001..=3600.0).contains(&options.warmup)
            || !(3..=100).contains(&options.repeats)
        {
            return Err("Use durations of 0.001–3600 seconds and 3–100 repeats".into());
        }
        Ok(options)
    }
}

#[derive(Serialize)]
struct Environment {
    temperature_c: Option<f64>,
    throttling: Option<String>,
}

fn environment() -> Environment {
    let temperature_c = fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .map(|v| v / 1000.0);
    let throttling = std::process::Command::new("vcgencmd")
        .arg("get_throttled")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|s| s.trim().to_owned());
    Environment {
        temperature_c,
        throttling,
    }
}

#[derive(Serialize)]
struct Summary {
    min_mib_s: f64,
    median_mib_s: f64,
    max_mib_s: f64,
}

impl Summary {
    fn from_samples(samples: &[measure::Sample]) -> Self {
        let mut rates: Vec<_> = samples.iter().map(|s| s.mib_s).collect();
        rates.sort_by(f64::total_cmp);
        let n = rates.len();
        Self {
            min_mib_s: rates[0],
            max_mib_s: rates[n - 1],
            median_mib_s: (rates[(n - 1) / 2] + rates[n / 2]) / 2.0,
        }
    }
}

#[derive(Serialize)]
struct ResultRow {
    #[serde(flatten)]
    scenario: Scenario,
    #[serde(flatten)]
    summary: Summary,
    samples: Vec<measure::Sample>,
}

#[derive(Serialize)]
struct Report {
    options: Options,
    architecture: &'static str,
    hostname: Option<String>,
    before: Environment,
    after: Environment,
    results: Vec<ResultRow>,
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{HELP}");
        return Ok(());
    }
    let options = Options::parse(args.into_iter())?;
    let mut entropy = fs::File::open("/dev/urandom")?;
    let mut key = [0; 32];
    for algorithm in Algorithm::ALL {
        entropy.read_exact(&mut key)?;
        crypto::validate(algorithm, &key)?;
    }
    entropy.read_exact(&mut key)?;
    let before = environment();
    let mut results = Vec::new();
    println!(
        "{:<20} {:<9} {:<9} {:>7} {:>7} {:>12} {:>12} {:>12}",
        "Algorithm", "Operation", "Mode", "KiB", "Threads", "Min MiB/s", "Med MiB/s", "Max MiB/s"
    );
    for algorithm in Algorithm::ALL
        .into_iter()
        .filter(|a| options.algorithms.contains(&a.name()))
    {
        for &size in &options.sizes_kib {
            for &threads in &options.threads {
                for operation in [Operation::Encrypt, Operation::Decrypt] {
                    for mode in [Mode::InPlace, Mode::Copy] {
                        let scenario = Scenario {
                            algorithm,
                            operation,
                            mode,
                            block_bytes: size * 1024,
                            threads,
                        };
                        measure::measure(scenario, Duration::from_secs_f64(options.warmup), &key)?;
                        let samples = (0..options.repeats)
                            .map(|_| {
                                measure::measure(
                                    scenario,
                                    Duration::from_secs_f64(options.seconds),
                                    &key,
                                )
                            })
                            .collect::<Result<Vec<_>, _>>()?;
                        let summary = Summary::from_samples(&samples);
                        println!(
                            "{:<20} {:<9} {:<9} {:>7} {:>7} {:>12.2} {:>12.2} {:>12.2}",
                            algorithm.name(),
                            operation.name(),
                            mode.name(),
                            size,
                            threads,
                            summary.min_mib_s,
                            summary.median_mib_s,
                            summary.max_mib_s
                        );
                        results.push(ResultRow {
                            scenario,
                            summary,
                            samples,
                        });
                    }
                }
            }
        }
    }
    let report = Report {
        options,
        architecture: std::env::consts::ARCH,
        hostname: fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|s| s.trim().into()),
        before,
        after: environment(),
        results,
    };
    export(&report)?;
    Ok(())
}

fn export(report: &Report) -> Result<(), Box<dyn Error>> {
    let mut json = BufWriter::new(fs::File::create(
        report.options.output.with_added_extension("json"),
    )?);
    serde_json::to_writer_pretty(&mut json, report)?;
    json.write_all(b"\n")?;
    json.flush()?;
    let mut csv = BufWriter::new(fs::File::create(
        report.options.output.with_added_extension("csv"),
    )?);
    writeln!(
        csv,
        "algorithm,operation,mode,block_bytes,threads,repeat,bytes,seconds,wall_seconds,mb_s,mib_s,cpu_seconds,cpu_utilization_pct,peak_rss_kib,min_mib_s,median_mib_s,max_mib_s"
    )?;
    for row in &report.results {
        let s = row.scenario;
        let stats = &row.summary;
        for (i, sample) in row.samples.iter().enumerate() {
            writeln!(
                csv,
                "{},{},{},{},{},{},{},{:.9},{:.9},{:.6},{:.6},{:.9},{:.6},{},{:.6},{:.6},{:.6}",
                s.algorithm.name(),
                s.operation.name(),
                s.mode.name(),
                s.block_bytes,
                s.threads,
                i + 1,
                sample.bytes,
                sample.seconds,
                sample.wall_seconds,
                sample.mb_s,
                sample.mib_s,
                sample.cpu_seconds,
                sample.cpu_utilization_pct,
                sample.peak_rss_kib,
                stats.min_mib_s,
                stats.median_mib_s,
                stats.max_mib_s
            )?;
        }
    }
    csv.flush()?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Err(error) = run() {
        eprintln!("rfs-crypto-bench: {error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
