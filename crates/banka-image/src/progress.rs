pub trait Progress: Sync {
    fn begin(&self, layers: usize, total_bytes: u64);
    fn advance(&self, bytes: u64);
    fn message(&self, text: &str);
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoProgress;

impl Progress for NoProgress {
    fn begin(&self, _layers: usize, _total_bytes: u64) {}
    fn advance(&self, _bytes: u64) {}
    fn message(&self, _text: &str) {}
}
