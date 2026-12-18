# RFS-030, RFS-031 и RFS-033 — основание выбора алгоритма

Решение утверждено владельцем 2026-12-18. RFS-030 (OpenSSL Benchmark) и RFS-031
(RustCrypto Benchmark) завершены. Ниже приведены подтверждённые владельцем
медианы финального **RustCrypto**-прогона, переданные в задании RFS-034.
Таблицы OpenSSL и исходные CSV/JSON этого прогона здесь не воспроизводятся.
RFS-032 (Network Benchmark) отменён.

| Параметр | Значение |
|---|---|
| Платформа | Raspberry Pi 4, ARM Cortex-A72, 4 ядра по 1,5 ГГц, 4 GB RAM |
| Архитектура | AArch64, SIMD NEON, аппаратные AES и PMULL отсутствуют |
| AES | RustCrypto `aes-gcm 0.11.0` с features `default`, `aes`, `alloc`, `getrandom` |
| ChaCha | RustCrypto `chacha20poly1305 0.10.1` с features `default`, `alloc`, `getrandom`, `rand_core` |

Методика и команды инструмента описаны в [README бенчмарка](../tools/crypto-bench/README.md).
Режим in-place измеряет AEAD на выделенном буфере. Copy включает копирование
в этот буфер. Подготовка данных исключена из замера AEAD, а расшифровка
проверяет тег. Это скорость криптографических операций в MiB/s, без HTTP,
дискового I/O и сетевых накладных расходов.

## Блок 1 МиБ, медианы

| Algorithm | Operation | Mode | Threads | MiB/s |
|---|---|---|---:|---:|
| AES-256-GCM | Encrypt | In-place | 1 | 27.45 |
| AES-256-GCM | Decrypt | In-place | 1 | 27.47 |
| AES-256-GCM | Encrypt | In-place | 4 | 104.46 |
| AES-256-GCM | Decrypt | In-place | 4 | 108.52 |
| XChaCha20-Poly1305 | Encrypt | In-place | 1 | 122.35 |
| XChaCha20-Poly1305 | Decrypt | In-place | 1 | 125.00 |
| XChaCha20-Poly1305 | Encrypt | In-place | 2 | 245.88 |
| XChaCha20-Poly1305 | Decrypt | In-place | 2 | 249.35 |
| XChaCha20-Poly1305 | Encrypt | In-place | 4 | 484.76 |
| XChaCha20-Poly1305 | Decrypt | In-place | 4 | 479.07 |

## XChaCha20-Poly1305, один поток, MiB/s

| Operation | 1 MiB | 4 MiB | 8 MiB |
|---|---:|---:|---:|
| Encrypt in-place | 122.35 | 122.38 | 122.93 |
| Encrypt copy | 115.63 | 117.42 | 117.59 |
| Decrypt in-place | 125.00 | 124.26 | 124.83 |
| Decrypt copy | 114.99 | 117.70 | 118.21 |

Для целевой платформы XChaCha20-Poly1305 быстрее AES-256-GCM примерно в
4,4–4,6 раза в приведённых сопоставимых сценариях. При переходе с 1 на 8
МиБ медианы in-place меняются менее чем на 0,5%, а выигрыш copy составляет
менее 3%. Утверждён блок **1 048 576 байт**: он снижает объём буферов на
операцию и даёт более мелкую гранулярность потоковой выдачи и Range.
RFS2 использует только XChaCha20-Poly1305. AES-GCM остаётся в отдельном
бенчмарке для истории сравнения. Дополнительные сетевые замеры и сравнение
на Intel или WSL в Phase 3 не требуются.
