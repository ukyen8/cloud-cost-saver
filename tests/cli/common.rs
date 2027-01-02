use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn cloud_cost_saver_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cloud-cost-saver"))
}

pub fn cloud_cost_saver_bin() -> Command {
    Command::new(cloud_cost_saver_bin_path())
}

pub fn ccs_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ccs"))
}

pub fn ccs_bin() -> Command {
    Command::new(ccs_bin_path())
}

pub fn fixture_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(relative)
}

pub fn copy_fixture(relative: &str, destination: &Path) {
    fs::copy(fixture_path(relative), destination).unwrap();
}
