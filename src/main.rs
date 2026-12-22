fn main() -> anyhow::Result<()> {
    pyx::run()
}

// Faster than the system's when many threads free each other's memory
#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
