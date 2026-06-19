use arrayvec::ArrayVec;

pub struct BreakpointScheduler {
    canary_addresses: Vec<u64>,
    current_batch_start: usize,
    breakpoint_count: u8,
}

impl BreakpointScheduler {
    pub fn new(canary_count: u8) -> Self {
        BreakpointScheduler {
            canary_addresses: Vec::with_capacity(canary_count as usize),
            current_batch_start: 0,
            breakpoint_count: 4,
        }
    }

    pub fn next_batch(&mut self) -> ArrayVec<u64, 4> {
        let mut batch = ArrayVec::new();
        let total = self.canary_addresses.len();

        if total == 0 {
            return batch;
        }

        for i in 0..self.breakpoint_count as usize {
            let idx = (self.current_batch_start + i) % total;
            if let Some(addr) = self.canary_addresses.get(idx) {
                batch.push(*addr);
            }
        }

        self.current_batch_start =
            (self.current_batch_start + self.breakpoint_count as usize) % total;

        batch
    }

    pub fn update_addresses(&mut self, addresses: &[u64]) {
        self.canary_addresses.clear();
        self.canary_addresses.extend_from_slice(addresses);
        self.current_batch_start = 0;
    }

    pub fn current_addresses(&self) -> &[u64] {
        &self.canary_addresses
    }
}
