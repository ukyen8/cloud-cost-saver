#[cfg(unix)]
mod unix_tests {
    use crate::common::{ccs_bin_path, fixture_path};
    use serde_json::Value;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use tempfile::TempDir;

    fn skill_runner_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("skills")
            .join("cloud-cost-saver")
            .join("scripts")
            .join("run-ccs.sh")
    }

    #[test]
    fn test_skill_bootstrap_script_download_sha256_verification_and_caching() {
        let dir = TempDir::new().unwrap();
        let release_dir = dir.path().join("mock_releases");
        let cache_dir = dir.path().join("cache");
        fs::create_dir_all(&release_dir).unwrap();

        let template_path = fixture_path("cfn/simple-s3-bucket.yaml");

        // Determine expected asset name for current Unix test host
        let os_name = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            "linux"
        };
        let arch_name = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        let asset_name = format!("cloud-cost-saver-{}-{}", os_name, arch_name);
        let staged_asset = release_dir.join(&asset_name);
        fs::copy(ccs_bin_path(), &staged_asset).unwrap();

        // Compute real SHA-256 of the binary using shasum/sha256sum
        let sha_out = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "if command -v sha256sum >/dev/null 2>&1; then sha256sum '{}'; else shasum -a 256 '{}'; fi",
                staged_asset.display(),
                staged_asset.display()
            ))
            .output()
            .unwrap();
        assert!(sha_out.status.success());
        fs::write(
            release_dir.join(format!("{}.sha256", asset_name)),
            &sha_out.stdout,
        )
        .unwrap();

        let base_url = format!("file://{}", release_dir.display());
        let script = skill_runner_path();

        // 1. First run downloads binary, verifies SHA-256, caches it, and emits pure JSON on stdout
        let run_ok = Command::new("bash")
            .arg(&script)
            .args([
                "scan",
                "-t",
                template_path.to_str().unwrap(),
                "--format",
                "json",
                "--no-fail",
            ])
            .env("CCS_SKIP_PATH_LOOKUP", "1")
            .env("CCS_CACHE_DIR", &cache_dir)
            .env("CCS_VERSION", "v0.6.0")
            .env("CCS_DOWNLOAD_BASE_URL", &base_url)
            .env("CCS_REQUIRE_SHA256", "1")
            .output()
            .unwrap();

        assert!(
            run_ok.status.success(),
            "Bootstrap failed: {}",
            String::from_utf8_lossy(&run_ok.stderr)
        );
        let parsed: Value =
            serde_json::from_slice(&run_ok.stdout).expect("stdout must be pure JSON");
        assert_eq!(parsed["schema_version"], "1.0");
        assert_eq!(parsed["findings"][0]["code"], "S3-001");
        assert!(cache_dir.join("bin/v0.6.0/ccs").is_file());

        // 2. Second run uses cached binary even when release source directory is removed
        fs::remove_file(&staged_asset).unwrap();
        let run_cached = Command::new("bash")
            .arg(&script)
            .args([
                "scan",
                "-t",
                template_path.to_str().unwrap(),
                "--format",
                "json",
                "--no-fail",
            ])
            .env("CCS_SKIP_PATH_LOOKUP", "1")
            .env("CCS_CACHE_DIR", &cache_dir)
            .env("CCS_VERSION", "v0.6.0")
            .env("CCS_DOWNLOAD_BASE_URL", &base_url)
            .output()
            .unwrap();
        assert!(run_cached.status.success());

        // 3. Tampered SHA-256 checksum is rejected and exits non-zero
        fs::copy(ccs_bin_path(), &staged_asset).unwrap();
        fs::write(
            release_dir.join(format!("{}.sha256", asset_name)),
            format!(
                "0000000000000000000000000000000000000000000000000000000000000000  {}\n",
                asset_name
            ),
        )
        .unwrap();

        let bad_cache = dir.path().join("bad_cache");
        let run_tampered = Command::new("bash")
            .arg(&script)
            .args(["scan", "-t", template_path.to_str().unwrap()])
            .env("CCS_SKIP_PATH_LOOKUP", "1")
            .env("CCS_CACHE_DIR", &bad_cache)
            .env("CCS_VERSION", "v0.6.0")
            .env("CCS_DOWNLOAD_BASE_URL", &base_url)
            .env("CCS_REQUIRE_SHA256", "1")
            .output()
            .unwrap();

        assert!(
            !run_tampered.status.success(),
            "Tampered checksum must fail"
        );
        let err_text = String::from_utf8_lossy(&run_tampered.stderr);
        assert!(err_text.contains("SHA-256 checksum mismatch"));
        assert!(!bad_cache.join("bin/v0.6.0/ccs").exists());
    }
}
