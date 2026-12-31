//! How large a snapshot's pages may be for a connection: each has to go out within [`Bounds::slow_send`], or the device
//! never gets past it.
//!
//! A device's ask for what follows a page says that it has that page, so the time between the two shows what its link
//! takes at least, whatever sockets and proxies hold on the way. Until then nothing is known, and a connection begins with
//! the pages other pulls have: a device that comes back after being too slow does as well.
//!
//! [`Bounds::slow_send`]: crate::Bounds::slow_send

use std::collections::HashMap;
use std::time::Duration;

use teisync_client::Incoming;
use teisync_foundation::SpaceId;
use teisync_storage::PAGE_BYTES;
use tokio::time::Instant;

/// A page is made to take this part of the time it may take. It is counted before compression, but as no more than this
/// many times its bytes on the wire: so the next one goes out in time over the same link even if it doesn't compress.
const PART: u32 = 4;

/// What a connection's last snapshot page says about its link.
#[derive(Default)]
pub(crate) struct Pace {
    /// The bytes the next page may hold; 0 while nothing is known.
    page: u32,
    /// Pages sent whose next one the device hasn't asked for: when, and how large they count.
    sent: HashMap<SpaceId, (Instant, usize)>,
}

impl Pace {
    /// The space of a page among `msgs` that the device will ask to go on from.
    pub(crate) fn paged(msgs: &[Incoming]) -> Option<SpaceId> {
        msgs.iter().find_map(|m| match m {
            Incoming::Snapshot { space, more: true, .. } => Some(*space),
            _ => None,
        })
    }

    /// A page of `space` goes out now, `bytes` large and `wire` once compressed.
    pub(crate) fn sent(&mut self, space: SpaceId, bytes: usize, wire: usize) {
        self.sent.insert(space, (Instant::now(), bytes.min(wire.saturating_mul(PART as usize))));
    }

    /// The device asks for what follows the last page of `space`, on a connection whose messages may take `limit`.
    pub(crate) fn asked(&mut self, space: SpaceId, limit: Duration) {
        let Some((at, bytes)) = self.sent.remove(&space) else { return };
        let took = at.elapsed().as_millis().max(1);
        let page = bytes as u128 * (limit / PART).as_millis() / took;
        self.page = u32::try_from(page).unwrap_or(u32::MAX).min(PAGE_BYTES);
    }

    /// The most the next page may hold, unless other pulls' pages hold more.
    pub(crate) const fn page(&self) -> u32 {
        self.page
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_page_is_as_large_as_a_quarter_of_the_time_takes() {
        const LIMIT: Duration = Duration::from_secs(16);
        const MIB: usize = 1 << 20;
        let (a, b) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let mut pace = Pace::default();
        assert_eq!(pace.page(), 0);
        for (took, page) in [(2000, 2 * MIB), (100, 8 * MIB), (0, 8 * MIB), (8000, MIB / 2)] {
            pace.sent(a, MIB, MIB / 2);
            pace.sent(b, 9 * MIB, 9 * MIB);
            tokio::time::sleep(Duration::from_millis(took)).await;
            pace.asked(a, LIMIT);
            assert_eq!(pace.page() as usize, page);
            // Without a page before it, an ask says nothing.
            tokio::time::sleep(Duration::from_secs(9)).await;
            pace.asked(a, LIMIT);
            assert_eq!(pace.page() as usize, page);
        }
        // Next to nothing on the wire says little about what else the link takes.
        pace.sent(a, MIB, MIB / 100);
        tokio::time::sleep(Duration::from_secs(1)).await;
        pace.asked(a, LIMIT);
        assert_eq!(pace.page() as usize, MIB / 100 * 4 * 4);
    }
}
