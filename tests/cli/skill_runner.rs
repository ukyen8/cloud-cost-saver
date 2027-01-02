#[cfg(unix)]
mod unix_tests {
    use crate::common::{ccs_bin, cloud_cost_saver_bin, cloud_cost_saver_bin_path, fixture_path};
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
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
    fn test_dual_binary_identity_version_and_help() {
        let primary_ver = cloud_cost_saver_bin().arg("--version").output().unwrap();
        assert!(primary_ver.status.success());
        let primary_str = String::from_utf8_lossy(&primary_ver.stdout);
        assert!(
            primary_str.contains("cloud-cost-saver"),
            "Primary binary --version must identify as cloud-cost-saver, got: {}",
            primary_str
        );

        let alias_ver = ccs_bin().arg("--version").output().unwrap();
        assert!(alias_ver.status.success());
        let alias_str = String::from_utf8_lossy(&alias_ver.stdout);
        assert!(
            alias_str.contains("cloud-cost-saver"),
            "Alias ccs --version must also identify as cloud-cost-saver, got: {}",
            alias_str
        );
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
        fs::copy(cloud_cost_saver_bin_path(), &staged_asset).unwrap();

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

        // 1. First run downloads binary, verifies SHA-256, caches it as cloud-cost-saver, and emits pure JSON on stdout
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
            .env("CCS_VERSION", "v0.7.0")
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
        assert_eq!(parsed["pricing_region"], "us-east-1");
        assert_eq!(parsed["findings"][0]["code"], "S3-001");
        assert!(cache_dir.join("bin/v0.7.0/cloud-cost-saver").is_file());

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
            .env("CCS_VERSION", "v0.7.0")
            .env("CCS_DOWNLOAD_BASE_URL", &base_url)
            .output()
            .unwrap();
        assert!(run_cached.status.success());

        // 3. Tampered SHA-256 checksum is rejected and exits non-zero
        fs::copy(cloud_cost_saver_bin_path(), &staged_asset).unwrap();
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
            .env("CCS_VERSION", "v0.7.0")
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
        assert!(!bad_cache.join("bin/v0.7.0/cloud-cost-saver").exists());
    }

    #[test]
    fn test_skill_runner_rejects_colliding_ccs_on_path_and_prefers_cloud_cost_saver() {
        let dir = TempDir::new().unwrap();
        // Copy run-ccs.sh outside REPO_ROOT so local target/ fallback cannot mask PATH behavior
        let isolated_skill_dir = dir.path().join("installed_skill/scripts");
        fs::create_dir_all(&isolated_skill_dir).unwrap();
        let isolated_script = isolated_skill_dir.join("run-ccs.sh");
        fs::copy(skill_runner_path(), &isolated_script).unwrap();
        fs::set_permissions(&isolated_script, fs::Permissions::from_mode(0o755)).unwrap();

        // Create a fake colliding `ccs` executable on PATH (simulating Claude Code Switcher)
        let fake_bin_dir = dir.path().join("fake_bin");
        fs::create_dir_all(&fake_bin_dir).unwrap();
        let fake_ccs = fake_bin_dir.join("ccs");
        fs::write(
            &fake_ccs,
            "#!/usr/bin/env bash\nif [[ \"${1:-}\" == \"--version\" ]]; then echo 'ccs 2.1.0 (Claude Code Switcher)'; exit 0; fi\nif [[ \"${1:-}\" == \"--help\" ]]; then echo 'Switch Claude Code and Codex profiles'; exit 0; fi\necho 'COLLISION_EXECUTED' >&2\nexit 99\n",
        )
        .unwrap();
        fs::set_permissions(&fake_ccs, fs::Permissions::from_mode(0o755)).unwrap();

        // Stage mock release asset for fallback download when PATH only has the colliding `ccs`
        let release_dir = dir.path().join("releases");
        let cache_dir = dir.path().join("cache");
        fs::create_dir_all(&release_dir).unwrap();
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
        fs::copy(cloud_cost_saver_bin_path(), release_dir.join(&asset_name)).unwrap();

        let sys_path = std::env::var("PATH").unwrap_or_default();
        let colliding_path = format!("{}:{}", fake_bin_dir.display(), sys_path);
        let template_path = fixture_path("cfn/simple-s3-bucket.yaml");

        // 1. With colliding `ccs` first on PATH, run-ccs.sh skips it and bootstraps real cloud-cost-saver
        let out_fallback = Command::new("bash")
            .arg(&isolated_script)
            .args([
                "scan",
                "-t",
                template_path.to_str().unwrap(),
                "--format",
                "json",
                "--no-fail",
            ])
            .env("PATH", &colliding_path)
            .env("CCS_CACHE_DIR", &cache_dir)
            .env("CCS_VERSION", "v0.7.0")
            .env(
                "CCS_DOWNLOAD_BASE_URL",
                format!("file://{}", release_dir.display()),
            )
            .output()
            .unwrap();

        assert!(
            out_fallback.status.success(),
            "Should skip colliding ccs and run real cloud-cost-saver, stderr: {}",
            String::from_utf8_lossy(&out_fallback.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out_fallback.stderr).contains("COLLISION_EXECUTED"),
            "Must never invoke colliding ccs binary"
        );
        let report: Value = serde_json::from_slice(&out_fallback.stdout).unwrap();
        assert_eq!(report["findings"][0]["code"], "S3-001");

        // 2. When `cloud-cost-saver` is also on PATH alongside colliding `ccs`, it prefers `cloud-cost-saver` directly
        fs::copy(
            cloud_cost_saver_bin_path(),
            fake_bin_dir.join("cloud-cost-saver"),
        )
        .unwrap();
        let empty_cache = dir.path().join("unused_cache");
        let out_prefer_primary = Command::new("bash")
            .arg(&isolated_script)
            .args([
                "scan",
                "-t",
                template_path.to_str().unwrap(),
                "--format",
                "json",
                "--no-fail",
            ])
            .env("PATH", &colliding_path)
            .env("CCS_CACHE_DIR", &empty_cache)
            .env("CCS_DOWNLOAD_BASE_URL", "file:///nonexistent")
            .output()
            .unwrap();
        assert!(out_prefer_primary.status.success());
        assert!(!empty_cache.exists());
    }
}
