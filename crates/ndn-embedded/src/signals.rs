//! Heapless embedded signal store — the bare-metal sibling of the native
//! `SignalsTable`. Implements the same [`ndn_signals_core`] `SignalView` /
//! `SignalStore` traits over fixed-capacity `heapless` tables, so a measured
//! strategy's decision kernel (e.g. CCLF) reads cross-layer inputs through the
//! identical seam on an MCU as on a server.
//!
//! Single-threaded: `set_*` uses `RefCell` interior mutability so a sensor
//! driver / ISR drain and the read path can share one `&SignalTable`. No alloc.

use core::cell::RefCell;

use heapless::Vec;
use ndn_signals_core::{LinkSignals, NodeSignals, SignalStore, SignalView};

use crate::face::FaceId;

/// Fixed-capacity per-face link store + a single node reading. `N` caps the
/// number of distinct faces with link signals.
pub struct SignalTable<const N: usize> {
    link: RefCell<Vec<(FaceId, LinkSignals), N>>,
    node: RefCell<NodeSignals>,
    neighbor: RefCell<Vec<(FaceId, NodeSignals), N>>,
}

impl<const N: usize> SignalTable<N> {
    pub const fn new() -> Self {
        Self {
            link: RefCell::new(Vec::new()),
            node: RefCell::new(NodeSignals {
                position: None,
                heading_cdeg: None,
                speed_cms: None,
                battery_pct: None,
                clock_ms: 0,
                updated_ms: 0,
            }),
            neighbor: RefCell::new(Vec::new()),
        }
    }
}

impl<const N: usize> Default for SignalTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

fn upsert<const N: usize, V: Copy>(vec: &mut Vec<(FaceId, V), N>, face: FaceId, val: V) {
    if let Some(slot) = vec.iter_mut().find(|(f, _)| *f == face) {
        slot.1 = val;
    } else {
        // Full table silently drops the newcomer — the constrained-node policy.
        let _ = vec.push((face, val));
    }
}

impl<const N: usize> SignalView<FaceId> for SignalTable<N> {
    fn link(&self, face: FaceId) -> Option<LinkSignals> {
        self.link
            .borrow()
            .iter()
            .find(|(f, _)| *f == face)
            .map(|(_, v)| *v)
    }
    fn node(&self) -> NodeSignals {
        *self.node.borrow()
    }
    fn neighbor(&self, face: FaceId) -> Option<NodeSignals> {
        self.neighbor
            .borrow()
            .iter()
            .find(|(f, _)| *f == face)
            .map(|(_, v)| *v)
    }
}

impl<const N: usize> SignalStore<FaceId> for SignalTable<N> {
    fn set_link(&self, face: FaceId, signals: LinkSignals) {
        upsert(&mut self.link.borrow_mut(), face, signals);
    }
    fn set_node(&self, signals: NodeSignals) {
        *self.node.borrow_mut() = signals;
    }
    fn set_neighbor(&self, face: FaceId, signals: NodeSignals) {
        upsert(&mut self.neighbor.borrow_mut(), face, signals);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heapless_store_round_trips() {
        let t = SignalTable::<4>::new();
        assert_eq!(t.link(1), None);
        t.set_link(
            1,
            LinkSignals {
                rssi_dbm: Some(-60),
                ..Default::default()
            },
        );
        t.set_link(
            1,
            LinkSignals {
                rssi_dbm: Some(-58),
                ..Default::default()
            },
        ); // upsert
        assert_eq!(t.link(1).and_then(|l| l.rssi_dbm), Some(-58));
        assert_eq!(t.link(2), None);

        t.set_node(NodeSignals {
            battery_pct: Some(80),
            ..Default::default()
        });
        assert_eq!(t.node().battery_pct, Some(80));
    }
}
