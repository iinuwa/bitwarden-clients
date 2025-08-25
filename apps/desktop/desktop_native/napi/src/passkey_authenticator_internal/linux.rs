use anyhow::{anyhow, Result};

pub fn register() -> Result<()> {
    linux_provider::register().map_err(|e| anyhow!(e))?;

    Ok(())
}
