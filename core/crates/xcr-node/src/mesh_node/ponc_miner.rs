// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Background CPU mining: the thread count setting, the hashrate gauges and the worker pool.

use std::sync::atomic::AtomicU32;

use super::*;

pub(super) static PONC_MINER_THREADS_OVERRIDE: AtomicUsize = AtomicUsize::new(0);
pub(super) static PONC_LOCAL_MINING_ENABLED: AtomicBool = AtomicBool::new(true);
/// Lock-free packed [`Option<MiningSchedule>`]:
/// `0` = no schedule (mine whenever `PONC_LOCAL_MINING_ENABLED` is true);
/// bit `0` set = `Some(MiningSchedule { start_minute: (v >> 1) & 0x7ff, end_minute: (v >> 13) & 0x7ff })`.
static PONC_MINING_SCHEDULE_PACKED: AtomicU32 = AtomicU32::new(0);
static LOCAL_UTC_OFFSET_CACHE: Mutex<Option<(Instant, i32)>> = Mutex::new(None);
pub(super) static PONC_HASHRATE_HPS: AtomicU64 = AtomicU64::new(0);
pub(super) static PONC_LOCAL_EPOCH_WEIGHT: AtomicU64 = AtomicU64::new(0);

/// Daily local-time window during which local PoNC CPU/GPU mining runs.
///
/// Outside the window, the node remains online in validate-only mode (verifying blocks/payments,
/// syncing state, relaying traffic, serving wallet RPC, and completing any active-epoch committee
/// votes) at 0% mining CPU and 0 W GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiningSchedule {
    /// Start minute of the local day (`0..1440`, e.g. `22 * 60` for `22:00`).
    pub start_minute: u16,
    /// End minute of the local day (`0..1440`, e.g. `7 * 60` for `07:00`).
    pub end_minute: u16,
}

impl MiningSchedule {
    /// Overnight preset (`22:00` – `07:00` local time).
    pub const OVERNIGHT: Self = Self {
        start_minute: 22 * 60,
        end_minute: 7 * 60,
    };
    /// Workday preset (`09:00` – `17:00` local time).
    pub const WORKDAY: Self = Self {
        start_minute: 9 * 60,
        end_minute: 17 * 60,
    };
    /// Evening preset (`18:00` – `00:00` local time).
    pub const EVENING: Self = Self {
        start_minute: 18 * 60,
        end_minute: 0,
    };

    /// Constructs a validated daily schedule (`0..1440`, `start_minute != end_minute`).
    pub fn new(start_minute: u16, end_minute: u16) -> Result<Self, String> {
        if start_minute >= 1_440 {
            return Err(format!("start_minute {start_minute} out of range 0..1440"));
        }
        if end_minute >= 1_440 {
            return Err(format!("end_minute {end_minute} out of range 0..1440"));
        }
        if start_minute == end_minute {
            return Err("mining schedule start and end times must differ".to_owned());
        }
        Ok(Self {
            start_minute,
            end_minute,
        })
    }

    /// Parses `"HH:MM-HH:MM"` (24-hour local time, e.g. `"22:00-07:00"` or `"09:00-17:30"`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        let (start_s, end_s) = trimmed.split_once('-').ok_or_else(|| {
            format!("invalid mining schedule '{trimmed}' (expected HH:MM-HH:MM, e.g. 22:00-07:00)")
        })?;
        let start_minute = parse_hhmm(start_s)?;
        let end_minute = parse_hhmm(end_s)?;
        Self::new(start_minute, end_minute)
    }

    /// Formats a minute-of-day (`0..1440`) as `"HH:MM"`.
    pub fn format_hhmm(minute: u16) -> String {
        let clamped = minute % 1_440;
        format!("{:02}:{:02}", clamped / 60, clamped % 60)
    }

    /// Formats this schedule as `"HH:MM-HH:MM"`.
    pub fn format_range(self) -> String {
        format!(
            "{}-{}",
            Self::format_hhmm(self.start_minute),
            Self::format_hhmm(self.end_minute)
        )
    }

    /// Returns `true` if `minute_of_day` (`0..1440`) falls inside this schedule window.
    ///
    /// Supports both same-day windows (`09:00-17:00`) and overnight wraparound (`22:00-07:00`).
    pub const fn is_active_at_minute(self, minute_of_day: u16) -> bool {
        let m = minute_of_day % 1_440;
        if self.start_minute < self.end_minute {
            m >= self.start_minute && m < self.end_minute
        } else {
            m >= self.start_minute || m < self.end_minute
        }
    }

    const fn pack(self) -> u32 {
        1u32 | ((self.start_minute as u32 & 0x7ff) << 1) | ((self.end_minute as u32 & 0x7ff) << 13)
    }

    const fn unpack(packed: u32) -> Option<Self> {
        if packed & 1 == 0 {
            return None;
        }
        let start_minute = ((packed >> 1) & 0x7ff) as u16;
        let end_minute = ((packed >> 13) & 0x7ff) as u16;
        if start_minute < 1_440 && end_minute < 1_440 && start_minute != end_minute {
            Some(Self {
                start_minute,
                end_minute,
            })
        } else {
            None
        }
    }
}

fn parse_hhmm(s: &str) -> Result<u16, String> {
    let trimmed = s.trim();
    let (h_s, m_s) = trimmed
        .split_once(':')
        .ok_or_else(|| format!("invalid time '{trimmed}' (expected HH:MM)"))?;
    if h_s.is_empty() || h_s.len() > 2 || m_s.len() != 2 {
        return Err(format!("invalid time '{trimmed}' (expected HH:MM)"));
    }
    let h: u16 = h_s
        .parse()
        .map_err(|_| format!("invalid hour in '{trimmed}'"))?;
    let m: u16 = m_s
        .parse()
        .map_err(|_| format!("invalid minute in '{trimmed}'"))?;
    if h >= 24 || m >= 60 {
        return Err(format!("time '{trimmed}' out of range 00:00..23:59"));
    }
    Ok(h * 60 + m)
}

/// Enables or disables local PoNC CPU/GPU mining at runtime without restarting the node.
///
/// When `false`, the node operates in **validate-only** mode: it continues syncing, validating,
/// relaying traffic (`EdgeRelay`), serving RPC, and voting on any active committee seat while
/// keeping PoNC CPU threads at 0% and GPU proving at 0 W.
pub fn set_local_mining_enabled(enabled: bool) {
    PONC_LOCAL_MINING_ENABLED.store(enabled, Ordering::Relaxed);
    if !enabled {
        PONC_HASHRATE_HPS.store(0, Ordering::Relaxed);
    }
}

/// Returns `true` when local PoNC mining is allowed (subject to any active [`MiningSchedule`]).
pub fn is_local_mining_enabled() -> bool {
    PONC_LOCAL_MINING_ENABLED.load(Ordering::Relaxed)
}

/// Configures an optional daily local-time [`MiningSchedule`].
///
/// Passing `Some(schedule)` keeps the node running 24/7 while enabling PoNC mining only inside
/// the configured local-time window and dropping to validate-only mode outside it. Passing `None`
/// removes any schedule restriction.
pub fn set_local_mining_schedule(schedule: Option<MiningSchedule>) {
    let packed = schedule.map_or(0, MiningSchedule::pack);
    PONC_MINING_SCHEDULE_PACKED.store(packed, Ordering::Relaxed);
}

/// Returns the active [`MiningSchedule`], if any.
pub fn current_local_mining_schedule() -> Option<MiningSchedule> {
    MiningSchedule::unpack(PONC_MINING_SCHEDULE_PACKED.load(Ordering::Relaxed))
}

/// Returns `true` if local PoNC mining should be running right now given both the master
/// [`is_local_mining_enabled`] flag and any configured [`MiningSchedule`].
pub fn is_local_mining_active_now() -> bool {
    if !is_local_mining_enabled() {
        return false;
    }
    match current_local_mining_schedule() {
        Some(sched) => sched.is_active_at_minute(current_local_minute_of_day()),
        None => true,
    }
}

/// Returns the current local time of day in minutes (`0..1440`), derived from the OS local UTC
/// offset (pure safe Rust, cached for 5 minutes).
pub fn current_local_minute_of_day() -> u16 {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let offset_secs = i64::from(local_utc_offset_minutes()) * 60;
    ((now_unix + offset_secs).rem_euclid(86_400) / 60) as u16
}

/// Formats a UTC offset in minutes as `"UTC"`, `"UTC+10:00"`, or `"UTC-05:30"`.
pub fn format_utc_offset(offset_minutes: i32) -> String {
    if offset_minutes == 0 {
        return "UTC".to_owned();
    }
    let sign = if offset_minutes >= 0 { '+' } else { '-' };
    let abs = offset_minutes.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60)
}

/// Detects the machine's current local UTC offset in minutes (east of UTC is positive, e.g. `+600`
/// for `UTC+10:00`), cached for 5 minutes so schedule checks have zero per-tick OS overhead.
pub fn local_utc_offset_minutes() -> i32 {
    const CACHE_TTL: Duration = Duration::from_secs(300);
    if let Ok(guard) = LOCAL_UTC_OFFSET_CACHE.lock()
        && let Some((sampled_at, cached)) = *guard
        && sampled_at.elapsed() < CACHE_TTL
    {
        return cached;
    }
    let detected = detect_local_utc_offset_minutes().clamp(-720, 840);
    if let Ok(mut guard) = LOCAL_UTC_OFFSET_CACHE.lock() {
        *guard = Some((Instant::now(), detected));
    }
    detected
}

fn detect_local_utc_offset_minutes() -> i32 {
    #[cfg(windows)]
    {
        detect_windows_utc_offset_minutes().unwrap_or(0)
    }
    #[cfg(unix)]
    {
        detect_unix_utc_offset_minutes().unwrap_or(0)
    }
    #[cfg(not(any(windows, unix)))]
    {
        0
    }
}

#[cfg(windows)]
fn detect_windows_utc_offset_minutes() -> Option<i32> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            "/v",
            "ActiveTimeBias",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_windows_active_time_bias(&stdout)
}

#[cfg(any(windows, test))]
fn parse_windows_active_time_bias(stdout: &str) -> Option<i32> {
    for line in stdout.lines() {
        if !line.contains("ActiveTimeBias") {
            continue;
        }
        let hex = line.split_whitespace().last()?;
        let stripped = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X"))?;
        let raw = u32::from_str_radix(stripped, 16).ok()?;
        let bias_west_minutes = raw as i32;
        return Some(-bias_west_minutes);
    }
    None
}

#[cfg(unix)]
fn detect_unix_utc_offset_minutes() -> Option<i32> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    if std::env::var_os("TZ").is_none()
        && let Ok(bytes) = std::fs::read("/etc/localtime")
        && let Some(secs) = parse_tzif_offset_secs(&bytes, now_unix)
    {
        return Some(secs / 60);
    }
    let out = std::process::Command::new("date").arg("+%z").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_date_plus_z(stdout.trim())
}

#[cfg(any(unix, test))]
fn parse_date_plus_z(spec: &str) -> Option<i32> {
    let b = spec.as_bytes();
    if b.len() != 5 {
        return None;
    }
    let sign = match b[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours: i32 = spec[1..3].parse().ok()?;
    let mins: i32 = spec[3..5].parse().ok()?;
    if hours > 14 || mins >= 60 {
        return None;
    }
    Some(sign * (hours * 60 + mins))
}

/// Pure-safe RFC 8536 TZif (v1/v2/v3) offset lookup for `now_unix` (seconds east of UTC).
#[cfg(any(unix, test))]
fn parse_tzif_offset_secs(data: &[u8], now_unix: i64) -> Option<i32> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let read_u32 = |off: usize| -> Option<usize> {
        let slice: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_be_bytes(slice) as usize)
    };
    let version = data[4];
    let (hdr_off, is_64) = if version == b'2' || version == b'3' {
        let isutcnt = read_u32(20)?;
        let isstdcnt = read_u32(24)?;
        let leapcnt = read_u32(28)?;
        let timecnt = read_u32(32)?;
        let typecnt = read_u32(36)?;
        let charcnt = read_u32(40)?;
        let v1_body = timecnt
            .checked_mul(5)?
            .checked_add(typecnt.checked_mul(6)?)?
            .checked_add(charcnt)?
            .checked_add(leapcnt.checked_mul(8)?)?
            .checked_add(isstdcnt)?
            .checked_add(isutcnt)?;
        let v2_off = 44usize.checked_add(v1_body)?;
        if data.get(v2_off..v2_off + 4)? == b"TZif" {
            (v2_off, true)
        } else {
            (0, false)
        }
    } else {
        (0, false)
    };

    let timecnt = read_u32(hdr_off + 32)?;
    let typecnt = read_u32(hdr_off + 36)?;
    if typecnt == 0 {
        return None;
    }
    let times_off = hdr_off + 44;
    let time_width = if is_64 { 8 } else { 4 };
    let idx_off = times_off.checked_add(timecnt.checked_mul(time_width)?)?;
    let ttinfo_off = idx_off.checked_add(timecnt)?;
    if data.len() < ttinfo_off.checked_add(typecnt.checked_mul(6)?)? {
        return None;
    }

    let mut chosen_type: usize = 0;
    for i in 0..timecnt {
        let t_pos = times_off + i * time_width;
        let t_val = if is_64 {
            i64::from_be_bytes(data[t_pos..t_pos + 8].try_into().ok()?)
        } else {
            i64::from(i32::from_be_bytes(data[t_pos..t_pos + 4].try_into().ok()?))
        };
        if t_val <= now_unix {
            chosen_type = usize::from(*data.get(idx_off + i)?);
        } else {
            break;
        }
    }
    if chosen_type >= typecnt {
        return None;
    }
    let utoff_pos = ttinfo_off + chosen_type * 6;
    Some(i32::from_be_bytes(
        data[utoff_pos..utoff_pos + 4].try_into().ok()?,
    ))
}

/// Dynamically sets the number of background CPU compute threads (`1..=32`) used for PoNC mining.
pub fn set_ponc_miner_threads(threads: usize) {
    PONC_MINER_THREADS_OVERRIDE.store(threads.clamp(1, 32), Ordering::Relaxed);
}

/// Returns the active number of CPU compute threads used by the background PoNC miner.
pub fn current_ponc_miner_threads() -> usize {
    let ov = PONC_MINER_THREADS_OVERRIDE.load(Ordering::Relaxed);
    if ov > 0 {
        return ov;
    }
    if cfg!(debug_assertions) {
        1
    } else {
        default_miner_threads(
            thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1),
        )
    }
}

/// Mining threads used when none are configured: half the cores, so the other half stays
/// free for checking proofs and signatures. Mining on every core slowed a three-node
/// test mesh from about 380 to 235 payments a second (`docs/CODE_EFFICIENCY_AND_QUALITY.md`).
pub(super) fn default_miner_threads(cores: usize) -> usize {
    (cores / 2).clamp(1, 32)
}

/// Returns the live measured PoNC CPU VM execution rate (`hashes / second`) across active cores.
pub fn local_ponc_hashrate_hps() -> u64 {
    PONC_HASHRATE_HPS.load(Ordering::Relaxed)
}

/// Returns the local node's verified Share-DAG compute weight in the current epoch.
pub fn local_ponc_epoch_weight() -> u64 {
    PONC_LOCAL_EPOCH_WEIGHT.load(Ordering::Relaxed)
}

pub(super) struct MinerTargetState {
    pub(super) epoch: EpochId,
    pub(super) epoch_seed: Hash32,
    /// The reward address shares commit to (`ComputeShare::reward`), per the epoch's rules.
    pub(super) reward: Option<Address>,
    /// PoNC difficulty, upgrade signal bits, and VM profile in force at `epoch`.
    pub(super) signal_bits: u32,
    pub(super) min_difficulty_q8: u32,
    pub(super) weight_base_q8: u32,
    pub(super) vm_cfg: PoncVmConfig,
    pub(super) enabled: bool,
    pub(super) stop_all: bool,
    pub(super) top2_weights: [u64; 2],
}

pub(super) struct BackgroundPoncPool {
    pub(super) target: Arc<Mutex<MinerTargetState>>,
    pub(super) rx: mpsc::Receiver<ComputeShare>,
}

impl BackgroundPoncPool {
    pub(super) fn spawn(author: Address, enable_pool: bool) -> Self {
        let (tx, rx) = mpsc::channel::<ComputeShare>();
        let target = Arc::new(Mutex::new(MinerTargetState {
            epoch: EpochId(0),
            epoch_seed: Hash32::ZERO,
            reward: None,
            signal_bits: 0,
            // Replaced by `sync_epoch` before mining is enabled.
            min_difficulty_q8: 0,
            weight_base_q8: 0,
            vm_cfg: PoncVmConfig::devnet_profile(),
            enabled: false,
            stop_all: !enable_pool,
            top2_weights: [0, 0],
        }));

        if enable_pool {
            let max_workers = thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1)
                .clamp(1, 32);
            let hash_counter = Arc::new(AtomicU64::new(0));
            let sample_clock = Arc::new(Mutex::new(Instant::now()));

            for worker_idx in 0..max_workers {
                let target_ref = Arc::clone(&target);
                let tx_out = tx.clone();
                let counter_ref = Arc::clone(&hash_counter);
                let clock_ref = Arc::clone(&sample_clock);

                thread::spawn(move || {
                    let mut step: u64 = 0;
                    let mut observed_epoch = EpochId(u64::MAX);
                    loop {
                        let (
                            epoch,
                            seed,
                            reward,
                            signal_bits,
                            min_difficulty_q8,
                            weight_base_q8,
                            vm_cfg,
                            enabled,
                            stop_all,
                            floor_w,
                        ) = {
                            let guard = lock_or_recover(&target_ref);
                            (
                                guard.epoch,
                                guard.epoch_seed,
                                guard.reward,
                                guard.signal_bits,
                                guard.min_difficulty_q8,
                                guard.weight_base_q8,
                                guard.vm_cfg,
                                guard.enabled,
                                guard.stop_all,
                                guard.top2_weights[0].min(guard.top2_weights[1]),
                            )
                        };
                        if stop_all {
                            break;
                        }
                        let active_limit = current_ponc_miner_threads();
                        if !enabled || worker_idx >= active_limit {
                            thread::sleep(Duration::from_millis(50));
                            continue;
                        }
                        if epoch != observed_epoch {
                            observed_epoch = epoch;
                            step = 0;
                        }

                        // The work is computed for the author and the reward address together.
                        let worker = share_worker(&author, reward.as_ref());
                        // Execute a non-blocking batch of 32 memory-hard CPU VM evaluations:
                        let mut best_in_batch: Option<ComputeShare> = None;
                        let mut min_needed = floor_w.saturating_add(floor_w / 10);
                        for _ in 0..32u64 {
                            let nonce = 1_000_000u64
                                .wrapping_add(epoch.0.wrapping_mul(1_000_003))
                                .wrapping_add(worker_idx as u64)
                                .wrapping_add(step.wrapping_mul(max_workers as u64));
                            step = step.wrapping_add(1);
                            let digest =
                                execute_ponc_vm(&seed, &worker, nonce, signal_bits, &vm_cfg);
                            let weight = canonical_cpu_share_weight_at_q8_with_baseline(
                                &digest,
                                min_difficulty_q8,
                                weight_base_q8,
                            );
                            if weight > min_needed {
                                let (maybe_sh, _) =
                                    ComputeShare::try_mine_cpu_share_budget_with_baseline(
                                        epoch,
                                        &seed,
                                        author,
                                        reward,
                                        Vec::new(),
                                        nonce,
                                        1,
                                        signal_bits,
                                        min_difficulty_q8,
                                        weight_base_q8,
                                        &vm_cfg,
                                    );
                                if let Some(sh) = maybe_sh {
                                    min_needed = sh.verified_weight;
                                    best_in_batch = Some(sh);
                                }
                            }
                        }

                        let prev_hashes = counter_ref.fetch_add(32, Ordering::Relaxed) + 32;
                        if worker_idx == 0
                            && let Ok(mut clk) = clock_ref.try_lock()
                        {
                            let elapsed = clk.elapsed().as_secs_f64();
                            if elapsed >= 1.0 {
                                let total = counter_ref.swap(0, Ordering::Relaxed);
                                PONC_HASHRATE_HPS
                                    .store((total as f64 / elapsed) as u64, Ordering::Relaxed);
                                *clk = Instant::now();
                            }
                        } else if prev_hashes > 1_000_000
                            && let Ok(mut clk) = clock_ref.try_lock()
                        {
                            let elapsed = clk.elapsed().as_secs_f64().max(0.05);
                            let total = counter_ref.swap(0, Ordering::Relaxed);
                            PONC_HASHRATE_HPS
                                .store((total as f64 / elapsed) as u64, Ordering::Relaxed);
                            *clk = Instant::now();
                        }

                        if let Some(candidate) = best_in_batch {
                            let should_send = {
                                let mut guard = lock_or_recover(&target_ref);
                                if guard.epoch == candidate.epoch && guard.enabled {
                                    let min_slot = if guard.top2_weights[0] <= guard.top2_weights[1]
                                    {
                                        0
                                    } else {
                                        1
                                    };
                                    let cur_min = guard.top2_weights[min_slot];
                                    if candidate.verified_weight
                                        > cur_min.saturating_add(cur_min / 10)
                                    {
                                        guard.top2_weights[min_slot] = candidate.verified_weight;
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            };
                            if should_send && tx_out.send(candidate).is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        }

        Self { target, rx }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sync_epoch(
        &self,
        epoch: EpochId,
        seed: Hash32,
        reward: Option<Address>,
        signal_bits: u32,
        min_difficulty_q8: u32,
        weight_base_q8: u32,
        rules: &ProtocolRules,
        enabled: bool,
    ) {
        let mut guard = lock_or_recover(&self.target);
        if guard.epoch != epoch
            || guard.epoch_seed != seed
            || guard.reward != reward
            || guard.signal_bits != signal_bits
        {
            guard.epoch = epoch;
            guard.epoch_seed = seed;
            guard.reward = reward;
            guard.signal_bits = signal_bits;
            guard.top2_weights = [0, 0];
        }
        guard.min_difficulty_q8 = min_difficulty_q8;
        guard.weight_base_q8 = weight_base_q8;
        guard.vm_cfg = rules.ponc_vm;
        guard.enabled = enabled;
        if !enabled {
            PONC_HASHRATE_HPS.store(0, Ordering::Relaxed);
        }
    }
}

impl Drop for BackgroundPoncPool {
    fn drop(&mut self) {
        let mut guard = lock_or_recover(&self.target);
        guard.stop_all = true;
        guard.enabled = false;
        drop(guard);
        PONC_HASHRATE_HPS.store(0, Ordering::Relaxed);
        PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod mining_schedule_tests {
    use super::*;

    #[test]
    fn mining_schedule_parses_formats_and_evaluates_same_day_and_overnight_windows() {
        let overnight = MiningSchedule::parse("22:00-07:00").expect("overnight schedule");
        assert_eq!(overnight, MiningSchedule::OVERNIGHT);
        assert_eq!(overnight.format_range(), "22:00-07:00");
        assert!(!overnight.is_active_at_minute(21 * 60 + 59));
        assert!(overnight.is_active_at_minute(22 * 60));
        assert!(overnight.is_active_at_minute(0));
        assert!(overnight.is_active_at_minute(6 * 60 + 59));
        assert!(!overnight.is_active_at_minute(7 * 60));
        assert!(!overnight.is_active_at_minute(14 * 60));

        let workday = MiningSchedule::parse("09:00-17:30").expect("workday schedule");
        assert_eq!(workday.format_range(), "09:00-17:30");
        assert!(!workday.is_active_at_minute(8 * 60 + 59));
        assert!(workday.is_active_at_minute(9 * 60));
        assert!(workday.is_active_at_minute(17 * 60 + 29));
        assert!(!workday.is_active_at_minute(17 * 60 + 30));

        assert_eq!(
            MiningSchedule::unpack(overnight.pack()),
            Some(MiningSchedule::OVERNIGHT)
        );
        assert_eq!(MiningSchedule::unpack(0), None);

        assert!(MiningSchedule::parse("09:00-09:00").is_err());
        assert!(MiningSchedule::parse("24:00-07:00").is_err());
        assert!(MiningSchedule::parse("22:60-07:00").is_err());
        assert!(MiningSchedule::parse("22:00").is_err());
    }

    #[test]
    fn utc_offset_parsers_and_formatter_handle_positive_negative_and_tzif() {
        assert_eq!(
            parse_windows_active_time_bias(
                "HKEY_LOCAL_MACHINE\\...\n    ActiveTimeBias    REG_DWORD    0xfffffda8\n"
            ),
            Some(600)
        );
        assert_eq!(
            parse_windows_active_time_bias("    ActiveTimeBias    REG_DWORD    0x12c\n"),
            Some(-300)
        );
        assert_eq!(parse_date_plus_z("+1000"), Some(600));
        assert_eq!(parse_date_plus_z("-0530"), Some(-330));
        assert_eq!(parse_date_plus_z("invalid"), None);
        assert_eq!(format_utc_offset(600), "UTC+10:00");
        assert_eq!(format_utc_offset(-330), "UTC-05:30");
        assert_eq!(format_utc_offset(0), "UTC");

        // Minimal valid TZif v1 payload: 0 transitions, 1 ttinfo with utoff = +36000s (UTC+10).
        let mut tzif = vec![0u8; 44 + 6];
        tzif[0..4].copy_from_slice(b"TZif");
        tzif[36..40].copy_from_slice(&1u32.to_be_bytes()); // typecnt = 1
        tzif[44..48].copy_from_slice(&36_000i32.to_be_bytes());
        assert_eq!(parse_tzif_offset_secs(&tzif, 1_798_761_600), Some(36_000));
    }
}
