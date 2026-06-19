use std::collections::HashMap;
use std::sync::Mutex;

pub struct ProcessTree {
    map: Mutex<HashMap<u32, u32>>,
    children: Mutex<HashMap<u32, Vec<u32>>>,
}

impl Default for ProcessTree {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTree {
    pub fn new() -> Self {
        ProcessTree {
            map: Mutex::new(HashMap::new()),
            children: Mutex::new(HashMap::new()),
        }
    }

    pub fn insert(&self, pid: u32, ppid: u32) {
        if let Ok(mut map) = self.map.lock() {
            map.insert(pid, ppid);
        }
        if let Ok(mut children) = self.children.lock() {
            children.entry(ppid).or_default().push(pid);
        }
    }

    pub fn remove(&self, pid: u32) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&pid);
        }
        if let Ok(mut children) = self.children.lock() {
            children.remove(&pid);
        }
    }

    pub fn get_ancestors(&self, pid: u32) -> Vec<u32> {
        let map = self.map.lock().unwrap();
        let mut ancestors = Vec::new();
        let mut current = pid;
        loop {
            if let Some(&parent) = map.get(&current) {
                if parent == 0 || parent == current {
                    break;
                }
                ancestors.push(parent);
                current = parent;
            } else {
                break;
            }
        }
        ancestors
    }

    pub fn get_descendants(&self, pid: u32) -> Vec<u32> {
        let children = self.children.lock().unwrap();
        let mut result = Vec::new();
        let mut stack = vec![pid];
        while let Some(current) = stack.pop() {
            if let Some(kids) = children.get(&current) {
                for &child in kids {
                    result.push(child);
                    stack.push(child);
                }
            }
        }
        result
    }

    pub fn get_parent(&self, pid: u32) -> Option<u32> {
        self.map.lock().ok().and_then(|m| m.get(&pid).copied())
    }
}
