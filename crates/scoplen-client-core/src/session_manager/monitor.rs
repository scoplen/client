// SPDX-License-Identifier: Apache-2.0
//! On-demand Linux counters, isolated from the terminal and its input stream.

use super::{Arc, ChannelEvent, Duration, Intent, SessionManager, Store, Uuid, mpsc, oneshot};
use crate::connection::SshConnection;
use serde::Serialize;
use specta::Type;

const UNAVAILABLE: &str = "Linux metrics unavailable";
const MAX_RESPONSE: usize = 4096;
pub(super) type Request = oneshot::Sender<Result<HostSample, String>>;

// No interpolation, PTY, agent forwarding or files written on the host. Never
// return process names, interface names, environment variables or stderr.
pub(crate) const PROBE: &[u8] = br#"LC_ALL=C awk '
BEGIN {
  if ((getline < "/proc/stat") <= 0 || $1 != "cpu" || NF < 5) exit 1
  for (i=2; i<=9; i++) total += $i
  idle=$5+$6
  available=swap=free="-"
  while ((getline < "/proc/meminfo") > 0) {
    if ($1=="MemTotal:") mem=$2
    if ($1=="MemAvailable:") available=$2
    if ($1=="SwapTotal:") swap=$2
    if ($1=="SwapFree:") free=$2
  }
  if (!mem || (getline < "/proc/uptime") <= 0) exit 1
  up=$1
  if ((getline < "/proc/loadavg") <= 0) exit 1
  load=$1
  while ((getline < "/proc/net/dev") > 0) {
    if ($1 ~ /:$/ && $1 != "lo:" && NF >= 17) {
      rx+=$2; tx+=$10; seen=1
    }
  }
  printf "SC1 %.0f %.0f %s %s %s %s %s %s ",total,idle,mem,available,swap,free,up,load
  if (seen) printf "%.0f %.0f\n",rx,tx
  else print "- -"
}' </dev/null || exit 1
LC_ALL=C df -Pk / 2>/dev/null | LC_ALL=C awk 'NR==2 {print $2, $3}'"#;

/// One non-persistent Linux sample. Byte and CPU counters are cumulative.
#[derive(Debug, Clone, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostSample {
    /// CPU ticks, excluding guest time already counted in user time.
    pub cpu_total: f64,
    /// Idle and I/O wait ticks.
    pub cpu_idle: f64,
    /// Total physical memory, KiB.
    pub memory_total_ki_b: f64,
    /// Kernel estimate of available memory, KiB.
    pub memory_available_ki_b: Option<f64>,
    /// Total swap, KiB.
    pub swap_total_ki_b: Option<f64>,
    /// Free swap, KiB.
    pub swap_free_ki_b: Option<f64>,
    /// Time since boot, seconds.
    pub uptime_seconds: f64,
    /// One-minute load average.
    pub load_one: f64,
    /// Received bytes across non-loopback interfaces.
    pub rx_bytes: Option<f64>,
    /// Transmitted bytes across non-loopback interfaces.
    pub tx_bytes: Option<f64>,
    /// Root filesystem size, KiB.
    pub root_total_ki_b: Option<f64>,
    /// Used space on the root filesystem, KiB.
    pub root_used_ki_b: Option<f64>,
}

fn parse(bytes: &[u8]) -> Option<HostSample> {
    fn number(text: &str) -> Option<f64> {
        let value = text.parse::<f64>().ok()?;
        (0.0..=9_007_199_254_740_991.0).contains(&value).then_some(value)
    }
    fn counter(text: &str) -> Option<f64> {
        number(text).filter(|value| value.fract() == 0.0)
    }
    fn optional(text: &str) -> Option<Option<f64>> {
        if text == "-" { Some(None) } else { counter(text).map(Some) }
    }
    let mut fields = std::str::from_utf8(bytes).ok()?.split_ascii_whitespace();
    if fields.next()? != "SC1" {
        return None;
    }
    let mut sample = HostSample {
        cpu_total: counter(fields.next()?)?,
        cpu_idle: counter(fields.next()?)?,
        memory_total_ki_b: counter(fields.next()?)?,
        memory_available_ki_b: optional(fields.next()?)?,
        swap_total_ki_b: optional(fields.next()?)?,
        swap_free_ki_b: optional(fields.next()?)?,
        uptime_seconds: number(fields.next()?)?,
        load_one: number(fields.next()?)?,
        rx_bytes: optional(fields.next()?)?,
        tx_bytes: optional(fields.next()?)?,
        root_total_ki_b: None,
        root_used_ki_b: None,
    };
    if let Some(total) = fields.next() {
        let total = counter(total)?;
        let used = counter(fields.next()?)?;
        if total == 0.0 || used > total || fields.next().is_some() {
            return None;
        }
        sample.root_total_ki_b = Some(total);
        sample.root_used_ki_b = Some(used);
    }
    if sample.cpu_total == 0.0
        || sample.cpu_idle > sample.cpu_total
        || sample.memory_total_ki_b == 0.0
        || sample.memory_available_ki_b.is_some_and(|x| x > sample.memory_total_ki_b)
        || sample.swap_free_ki_b > sample.swap_total_ki_b
        || sample.rx_bytes.is_some() != sample.tx_bytes.is_some()
    {
        return None;
    }
    Some(sample)
}

async fn read_sample(connection: &SshConnection, reply: &Request) -> Option<HostSample> {
    // The caller has a deadline, but don't abandon a pending channel open. A late
    // confirmation still needs a close or it can consume a server session slot.
    let mut channel = connection.authenticated_connection().ok()?.open_session().await.ok()?;
    let read = async {
        if reply.is_closed() {
            return None;
        }
        channel.exec(true, PROBE).await.ok()?;
        let mut buffer = Vec::new();
        let mut exited = false;
        while let Some(event) = channel.next_event().await.ok()? {
            match event {
                ChannelEvent::Data(bytes) if buffer.len() + bytes.len() <= MAX_RESPONSE => {
                    buffer.extend(bytes)
                }
                ChannelEvent::ExitStatus(0) => exited = true,
                ChannelEvent::Close => break,
                ChannelEvent::Eof | ChannelEvent::Success => {}
                _ => return None,
            }
        }
        if exited { parse(&buffer) } else { None }
    };
    let result = tokio::time::timeout(Duration::from_secs(4), read).await.ok().flatten();
    let _ = channel.close().await;
    result
}

// An unavailable monitor must never win the manager's select and close the shell.
pub(super) async fn serve(connection: &SshConnection, mut requests: mpsc::Receiver<Request>) {
    while let Some(reply) = requests.recv().await {
        if reply.is_closed() {
            continue;
        }
        let result = read_sample(connection, &reply).await;
        let _ = reply.send(result.ok_or_else(|| UNAVAILABLE.to_owned()));
    }
    std::future::pending::<()>().await;
}

impl SessionManager {
    /// Request one sample from an existing Local or Personal terminal, never a team channel.
    pub async fn host_sample(
        &self,
        store: &Arc<Store>,
        session_id: &str,
        transport_id: &str,
    ) -> Result<HostSample, String> {
        let id = Uuid::parse_str(transport_id).map_err(|_| UNAVAILABLE)?;
        let sender = || {
            let sessions = self.sessions.lock().ok()?;
            let entry = sessions.get(session_id)?;
            let active = entry.active.as_ref()?;
            let owner = entry.checkpoint.as_ref()?;
            if !entry.pty
                || !active.ready
                || active.id != id
                || owner.transport != id
                || !Arc::ptr_eq(&owner.store, store)
                || *entry.intent.borrow() != Intent::None
                || active.context.as_ref()?.source.is_some()
            {
                return None;
            }
            entry.monitor.clone()
        };
        let channel = sender().ok_or(UNAVAILABLE)?;
        let (reply, received) = oneshot::channel();
        channel.try_send(reply).map_err(|_| UNAVAILABLE)?;
        let sample = tokio::time::timeout(Duration::from_secs(7), received)
            .await
            .map_err(|_| UNAVAILABLE)?
            .map_err(|_| UNAVAILABLE)??;
        sender().ok_or(UNAVAILABLE)?;
        Ok(sample)
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn distinguishes_missing_metrics_from_zero_and_rejects_invalid_counters() {
        let text = "SC1 987 123 2000 - 0 0 37.5 0.42 - -";
        let sample = parse(text.as_bytes()).unwrap();
        assert_eq!(sample.memory_available_ki_b, None);
        assert_eq!(sample.swap_free_ki_b, Some(0.0));
        assert_eq!(sample.root_used_ki_b, None);
        for invalid in [
            text.replace("987", "99"),
            text.replace("2000", "0"),
            text.replace("37.5", "NaN"),
            text.replace("0.42", "inf"),
            format!("{text} 1 2"),
            format!("{text} 10 1 junk"),
        ] {
            assert!(parse(invalid.as_bytes()).is_none());
        }
    }
}
