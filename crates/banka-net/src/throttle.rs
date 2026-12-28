use std::cell::Cell;
use std::time::{Duration, Instant};

const BURST: u32 = 20;
const INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct Throttle {
    left: Cell<u32>,
    updated: Cell<Instant>,
}

impl Default for Throttle {
    fn default() -> Self {
        Self { left: Cell::new(BURST), updated: Cell::new(Instant::now()) }
    }
}

impl Throttle {
    pub fn permit(&self) -> bool {
        self.permit_at(Instant::now())
    }

    fn permit_at(&self, now: Instant) -> bool {
        let gained = now.duration_since(self.updated.get()).as_secs() / INTERVAL.as_secs();
        if gained > 0 {
            self.updated.set(now);
            self.left.set(self.left.get().saturating_add(gained.min(BURST.into()) as u32).min(BURST));
        }
        let left = self.left.get();
        self.left.set(left.saturating_sub(1));
        left > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded() {
        let t = Throttle::default();
        let start = Instant::now();
        assert_eq!((0..1000).filter(|_| t.permit_at(start)).count(), BURST as usize);
        let later = start + INTERVAL * 3;
        assert_eq!((0..1000).filter(|_| t.permit_at(later)).count(), 3);
        assert_eq!((0..1000).filter(|_| t.permit_at(later + INTERVAL * 1000)).count(), BURST as usize);
    }
}
