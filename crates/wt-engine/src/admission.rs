//! Admission des connexions du leurre : bornes explicites et quota par source
//! (ADR-0002 D16, invariant 8).
//!
//! Le quota compte par `/32` en IPv4 et par `/64` en IPv6, comme les quotas de
//! l'ADR-0003. Il ne protege pas d'une attaque distribuee : ce sont les
//! echeances absolues par connexion qui en limitent l'effet.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Bornes effectives appliquees aux connexions entrantes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Connexions simultanees, toutes sources confondues.
    pub max_connections: usize,
    /// Connexions simultanees par source (`/32` IPv4, `/64` IPv6).
    pub max_connections_per_source: usize,
    /// Delai absolu de reception d'une requete entiere, a partir de son
    /// premier octet. Jamais rearme par les octets suivants.
    pub request_timeout: Duration,
    /// Delai absolu d'envoi d'une reponse.
    pub write_timeout: Duration,
}

/// Compartiment de comptage d'une source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SourceKey {
    V4([u8; 4]),
    V6([u16; 4]),
}

impl SourceKey {
    /// Une adresse IPv4 mappee en IPv6 (`::ffff:a.b.c.d`, ecoute double pile)
    /// est comptee en IPv4 : sinon tous les clients IPv4 partageraient un /64.
    fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(address) => Self::V4(address.octets()),
            IpAddr::V6(address) => {
                let [a, b, c, d, ..] = address.segments();
                Self::V6([a, b, c, d])
            }
        }
    }
}

type Counts = BTreeMap<SourceKey, usize>;

/// Quota de connexions simultanees par source.
#[derive(Debug, Clone)]
pub struct SourceQuota {
    max_per_source: usize,
    counts: Arc<Mutex<Counts>>,
}

impl SourceQuota {
    /// Construit un quota vide.
    pub fn new(max_per_source: usize) -> Self {
        Self {
            max_per_source,
            counts: Arc::new(Mutex::new(Counts::new())),
        }
    }

    /// Reserve une place, ou `None` si la source a atteint son plafond. La
    /// place est rendue a la destruction du jeton.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<SourcePermit> {
        let key = SourceKey::from_ip(ip);
        let mut counts = lock(&self.counts);
        let used = counts.get(&key).copied().unwrap_or(0);
        if used >= self.max_per_source {
            return None;
        }
        counts.insert(key, used.saturating_add(1));
        Some(SourcePermit {
            key,
            counts: Arc::clone(&self.counts),
        })
    }
}

/// Place occupee par une connexion. Possedee par la tache de la connexion,
/// elle est rendue dans tous les cas de sortie : fin, panique, annulation.
#[derive(Debug)]
pub struct SourcePermit {
    key: SourceKey,
    counts: Arc<Mutex<Counts>>,
}

impl Drop for SourcePermit {
    fn drop(&mut self) {
        let mut counts = lock(&self.counts);
        let left = counts
            .get(&self.key)
            .copied()
            .unwrap_or(0)
            .saturating_sub(1);
        if left == 0 {
            // Les sources inactives ne doivent pas occuper de memoire.
            counts.remove(&self.key);
        } else {
            counts.insert(self.key, left);
        }
    }
}

fn lock(counts: &Mutex<Counts>) -> MutexGuard<'_, Counts> {
    counts
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn quota_accepts_limit_and_refuses_limit_plus_one_per_source() {
        let quota = SourceQuota::new(2);
        let first = quota.try_acquire(ip("192.0.2.1")).unwrap();
        let _second = quota.try_acquire(ip("192.0.2.1")).unwrap();
        assert!(quota.try_acquire(ip("192.0.2.1")).is_none());
        let _other = quota.try_acquire(ip("192.0.2.2")).unwrap();
        drop(first);
        let _third = quota.try_acquire(ip("192.0.2.1")).unwrap();
        assert!(quota.try_acquire(ip("192.0.2.1")).is_none());
    }

    #[test]
    fn released_sources_leave_no_entry() {
        let quota = SourceQuota::new(3);
        let first = quota.try_acquire(ip("192.0.2.1")).unwrap();
        let second = quota.try_acquire(ip("192.0.2.1")).unwrap();
        drop(first);
        assert_eq!(lock(&quota.counts).values().copied().sum::<usize>(), 1);
        drop(second);
        assert!(lock(&quota.counts).is_empty());
    }

    #[test]
    fn ipv6_counts_by_slash_64_and_mapped_ipv4_by_address() {
        let quota = SourceQuota::new(1);
        let _v6 = quota.try_acquire(ip("2001:db8:0:1::1")).unwrap();
        assert!(quota.try_acquire(ip("2001:db8:0:1:ffff::2")).is_none());
        let _next = quota.try_acquire(ip("2001:db8:0:2::1")).unwrap();
        let _mapped = quota.try_acquire(ip("::ffff:192.0.2.1")).unwrap();
        assert!(quota.try_acquire(ip("192.0.2.1")).is_none());
        let _mapped_other = quota.try_acquire(ip("::ffff:192.0.2.2")).unwrap();
    }

    #[test]
    fn permit_is_released_on_panic_and_abort() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let quota = SourceQuota::new(1);
            let permit = quota.try_acquire(ip("192.0.2.1")).unwrap();
            let task = tokio::spawn(async move {
                let _permit = permit;
                panic!("panique de test");
            });
            assert!(task.await.unwrap_err().is_panic());
            let permit = quota.try_acquire(ip("192.0.2.1")).unwrap();
            let task = tokio::spawn(async move {
                let _permit = permit;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            assert!(quota.try_acquire(ip("192.0.2.1")).is_none());
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert!(quota.try_acquire(ip("192.0.2.1")).is_some());
        });
    }
}
