fn main() -> anyhow::Result<()> {
    pyx::run()
}

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;
