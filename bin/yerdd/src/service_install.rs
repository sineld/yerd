//! Service install: download a prebuilt service archive from yerd's own
//! distribution and unpack it into yerd's data dir.
//!
//! Mirrors `php_install` (the I/O edge; version resolution + tar-member safety
//! are pure helpers from `yerd-services` / `yerd-php`). Unlike PHP - a single
//! binary - a service archive is a small tree (`bin/`, `lib/`, …), so the whole
//! archive is unpacked (each member zip-slip-guarded) into a staging dir, then
//! atomically renamed into place. Archives are not sha-pinned; the listing is
//! minisign-verified only when the build carries a services listing key (see
//! [`fetch_listing`]).

use std::path::Path;

use yerd_php::is_safe_member;
use yerd_supervise::Downloader;

use yerd_platform::PlatformDirs;
use yerd_services::version::{self, VERSION_MARKER};
use yerd_services::{
    current_os_arch, listing_sig_url, listing_url, resolve_from_listing, DatadirScope,
    ServiceError, ServiceVersion,
};

/// Download the `services.json` listing and return its body.
///
/// The single choke point for every services listing read. With
/// `public_key` set (production passes
/// [`yerd_update::SERVICES_LISTING_PUBLIC_KEY`]) the detached
/// `services.json.minisig` is fetched and verified first, mirroring
/// `php_install::fetch_verified_listing`: a missing signature or a failed
/// verification is an error, never a fallback to the unsigned body, and the body
/// must be valid UTF-8 so the parsed listing is exactly what was signed. With no
/// key the listing is read as before.
pub(crate) async fn fetch_listing(
    dl: &dyn Downloader,
    public_key: Option<&str>,
) -> Result<String, ServiceError> {
    let body = dl.download(&listing_url()).await?;
    let Some(public_key) = public_key else {
        return Ok(String::from_utf8_lossy(&body).into_owned());
    };
    let sig = dl.download(&listing_sig_url()).await?;
    let sig = String::from_utf8_lossy(&sig);
    yerd_update::verify_minisign(public_key, &sig, &body).map_err(|e| {
        tracing::warn!(error = %e, "services listing signature verification failed");
        ServiceError::ListingUntrusted
    })?;
    String::from_utf8(body).map_err(|e| ServiceError::ListingParse {
        detail: format!("listing body is not valid UTF-8: {e}"),
    })
}

/// Install `service_id` at `version` into `data/services/<id>/<version>/`.
///
/// Resolves the artifact from yerd's services listing, downloads the `.tar.gz`,
/// safely unpacks it into a staging dir, verifies the server binary is present,
/// then atomically swaps it into place and records the version marker.
/// Idempotent: reinstalling replaces the dir.
///
/// `server_binary` is the expected `bin/<name>` of the type's server; a
/// versioned type that reaches install always has one, so `None` is rejected.
pub async fn install(
    service_id: &str,
    server_binary: Option<&str>,
    version: &ServiceVersion,
    dirs: &PlatformDirs,
    dl: &dyn Downloader,
) -> Result<(), ServiceError> {
    let server_binary = server_binary.ok_or_else(|| ServiceError::Unsupported {
        service: service_id.to_owned(),
        detail: "type has no server binary".into(),
    })?;

    let (os, arch) = current_os_arch()?;
    let listing = fetch_listing(dl, yerd_update::SERVICES_LISTING_PUBLIC_KEY).await?;
    let artifact = resolve_from_listing(&listing, service_id, version, os, arch)?;

    let svc_root = version::service_root(dirs, service_id);
    fs_ctx(std::fs::create_dir_all(&svc_root), &svc_root)?;
    let staging = svc_root.join(format!(".staging-{version}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);

    if let Err(e) = stage(server_binary, &artifact.url, dl, &staging).await {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }

    let final_dir = version::install_dir(dirs, service_id, version);
    if final_dir.exists() {
        if let Err(e) = std::fs::remove_dir_all(&final_dir) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(fs_err(&final_dir, &e));
        }
    }
    fs_ctx(std::fs::rename(&staging, &final_dir), &final_dir)
}

/// Remove an installed version's files. With `purge`, also delete the engine's
/// stored data (destructive). For exact-version-scoped services this removes
/// the target store plus orphaned `data-*` stores, while preserving stores
/// owned by other versions whose expected server binary is still installed.
/// Returns the selected version's retained datadir path when data was kept.
///
/// `datadir_scope` selects the engine's compatibility layout.
pub fn uninstall(
    service_id: &str,
    server_binary: Option<&str>,
    datadir_scope: DatadirScope,
    version: &ServiceVersion,
    dirs: &PlatformDirs,
    purge: bool,
) -> Result<Option<std::path::PathBuf>, ServiceError> {
    let dir = version::install_dir(dirs, service_id, version);
    if dir.exists() {
        fs_ctx(std::fs::remove_dir_all(&dir), &dir)?;
    }
    let datadir = version::datadir(dirs, service_id, datadir_scope, version);
    if purge {
        if matches!(datadir_scope, DatadirScope::Version) {
            purge_version_datadirs(dirs, service_id, server_binary, version)?;
        } else if datadir.exists() {
            fs_ctx(std::fs::remove_dir_all(&datadir), &datadir)?;
        }
        Ok(None)
    } else {
        Ok(datadir.exists().then_some(datadir))
    }
}

/// Delete only exact-version datadirs under this service root. Install dirs,
/// staging dirs, notices, and unrelated entries are deliberately untouched.
fn purge_version_datadirs(
    dirs: &PlatformDirs,
    service_id: &str,
    server_binary: Option<&str>,
    target_version: &ServiceVersion,
) -> Result<(), ServiceError> {
    let root = version::service_root(dirs, service_id);
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(fs_err(&root, &e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| fs_err(&root, &e))?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix("data-")) else {
            continue;
        };
        if !entry
            .file_type()
            .map_err(|e| fs_err(&entry.path(), &e))?
            .is_dir()
        {
            continue;
        }
        let owned_by_other_install = suffix != target_version.as_str()
            && server_binary.is_some_and(|binary| {
                suffix
                    .parse::<ServiceVersion>()
                    .is_ok_and(|installed_version| {
                        version::server_path(dirs, service_id, binary, &installed_version).is_file()
                    })
            });
        if !owned_by_other_install {
            let path = entry.path();
            fs_ctx(std::fs::remove_dir_all(&path), &path)?;
        }
    }
    Ok(())
}

async fn stage(
    server_binary: &str,
    url: &str,
    dl: &dyn Downloader,
    staging: &Path,
) -> Result<(), ServiceError> {
    let bytes = dl.download(url).await?;
    fs_ctx(std::fs::create_dir_all(staging), staging)?;
    extract_all(&bytes, staging, url)?;

    let server = staging.join("bin").join(server_binary);
    if !server.is_file() {
        return Err(ServiceError::Extract {
            what: url.to_owned(),
            detail: format!("archive missing bin/{server_binary}"),
        });
    }
    let marker = staging.join(VERSION_MARKER);
    fs_ctx(std::fs::write(&marker, b"installed"), &marker)?;
    Ok(())
}

/// Unpack every member of a `.tar.gz` into `dest`, rejecting unsafe member names
/// (zip-slip / traversal / absolute) and preserving Unix permission bits (so the
/// server binary stays executable).
fn extract_all(gz_bytes: &[u8], dest: &Path, url: &str) -> Result<(), ServiceError> {
    let decoder = flate2::read::GzDecoder::new(gz_bytes);
    let mut archive = tar::Archive::new(decoder);
    archive.set_preserve_permissions(true);
    let entries = archive.entries().map_err(|e| extract_err(url, &e))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| extract_err(url, &e))?;
        let path = entry.path().map_err(|e| extract_err(url, &e))?.into_owned();
        let name = path.to_string_lossy().into_owned();
        if !is_safe_member(&name) {
            return Err(extract_msg(url, format!("unsafe archive member {name:?}")));
        }
        let out = dest.join(&path);
        if let Some(parent) = out.parent() {
            fs_ctx(std::fs::create_dir_all(parent), parent)?;
        }
        entry.unpack(&out).map_err(|e| extract_err(url, &e))?;
    }
    Ok(())
}

fn fs_ctx<T>(r: std::io::Result<T>, path: &Path) -> Result<T, ServiceError> {
    r.map_err(|e| fs_err(path, &e))
}

fn fs_err(path: &Path, e: &std::io::Error) -> ServiceError {
    ServiceError::Extract {
        what: path.display().to_string(),
        detail: e.to_string(),
    }
}

fn extract_err(url: &str, e: &dyn std::fmt::Display) -> ServiceError {
    extract_msg(url, e.to_string())
}

fn extract_msg(url: &str, detail: String) -> ServiceError {
    ServiceError::Extract {
        what: url.to_owned(),
        detail,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const LISTING: &str = r#"{"schema":1,"services":{"redis":{"versions":[{"version":"9.1.0","platforms":["linux-x86_64"]}]}}}"#;

    /// Serves the listing and, when present, its signature, by URL.
    struct ListingDl {
        body: String,
        sig: Option<String>,
    }

    #[async_trait::async_trait]
    impl Downloader for ListingDl {
        async fn download(&self, url: &str) -> Result<Vec<u8>, yerd_supervise::DownloadError> {
            let missing = || yerd_supervise::DownloadError::Transport {
                url: url.to_owned(),
                reason: "404".into(),
            };
            if url == listing_url() {
                Ok(self.body.clone().into_bytes())
            } else if url == listing_sig_url() {
                self.sig.clone().map(String::into_bytes).ok_or_else(missing)
            } else {
                Err(missing())
            }
        }
    }

    #[tokio::test]
    async fn signed_listing_verifies_with_its_key() {
        let signed = crate::test_support::sign_manifest(LISTING);
        let dl = ListingDl {
            body: signed.manifest.clone(),
            sig: Some(signed.minisig.clone()),
        };
        let body = fetch_listing(&dl, Some(&signed.public_key)).await.unwrap();
        assert_eq!(body, LISTING);
    }

    #[tokio::test]
    async fn tampered_listing_is_untrusted() {
        let signed = crate::test_support::sign_manifest(LISTING);
        let dl = ListingDl {
            body: signed.manifest.replace("9.1.0", "9.9.9"),
            sig: Some(signed.minisig.clone()),
        };
        let err = fetch_listing(&dl, Some(&signed.public_key))
            .await
            .unwrap_err();
        assert!(matches!(err, ServiceError::ListingUntrusted), "got {err:?}");
    }

    #[tokio::test]
    async fn listing_signed_by_another_key_is_untrusted() {
        let signed = crate::test_support::sign_manifest(LISTING);
        let other = crate::test_support::sign_manifest(LISTING);
        let dl = ListingDl {
            body: signed.manifest.clone(),
            sig: Some(signed.minisig.clone()),
        };
        let err = fetch_listing(&dl, Some(&other.public_key))
            .await
            .unwrap_err();
        assert!(matches!(err, ServiceError::ListingUntrusted), "got {err:?}");
    }

    #[tokio::test]
    async fn missing_signature_fails_when_a_key_is_configured() {
        let signed = crate::test_support::sign_manifest(LISTING);
        let dl = ListingDl {
            body: signed.manifest.clone(),
            sig: None,
        };
        let err = fetch_listing(&dl, Some(&signed.public_key))
            .await
            .unwrap_err();
        assert!(matches!(err, ServiceError::Download(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn without_a_key_the_unsigned_listing_is_read_as_before() {
        let dl = ListingDl {
            body: LISTING.to_owned(),
            sig: None,
        };
        assert_eq!(fetch_listing(&dl, None).await.unwrap(), LISTING);
    }

    fn dirs_in(root: &Path) -> PlatformDirs {
        PlatformDirs {
            config: root.join("config"),
            data: root.join("data"),
            state: root.join("state"),
            cache: root.join("cache"),
            runtime: root.join("runtime"),
        }
    }

    #[test]
    fn version_scoped_purge_removes_all_retained_datadirs_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = dirs_in(tmp.path());
        let root = version::service_root(&dirs, "meilisearch");
        for name in ["data-1.10", "data-1.11", "data-1.12", "1.12", ".staging-x"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        std::fs::write(root.join("data-not-a-directory"), b"keep").unwrap();

        uninstall(
            "meilisearch",
            Some("meilisearch"),
            DatadirScope::Version,
            &"1.12".parse().unwrap(),
            &dirs,
            true,
        )
        .unwrap();

        for name in ["data-1.10", "data-1.11", "data-1.12", "1.12"] {
            assert!(!root.join(name).exists(), "{name} should be removed");
        }
        assert!(root.join(".staging-x").is_dir());
        assert!(root.join("data-not-a-directory").is_file());
    }

    #[test]
    fn version_scoped_uninstall_without_purge_retains_every_datadir() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = dirs_in(tmp.path());
        let root = version::service_root(&dirs, "meilisearch");
        for name in ["data-1.11", "data-1.12", "1.12"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }

        let retained = uninstall(
            "meilisearch",
            Some("meilisearch"),
            DatadirScope::Version,
            &"1.12".parse().unwrap(),
            &dirs,
            false,
        )
        .unwrap();

        assert_eq!(retained, Some(root.join("data-1.12")));
        assert!(root.join("data-1.11").is_dir());
        assert!(root.join("data-1.12").is_dir());
    }

    #[test]
    fn version_scoped_purge_preserves_datadir_owned_by_another_install() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = dirs_in(tmp.path());
        let root = version::service_root(&dirs, "meilisearch");
        for version in ["1.11", "1.12"] {
            std::fs::create_dir_all(root.join(version).join("bin")).unwrap();
            std::fs::write(root.join(version).join("bin/meilisearch"), b"binary").unwrap();
            std::fs::create_dir_all(root.join(format!("data-{version}"))).unwrap();
        }
        std::fs::create_dir_all(root.join("data-1.10")).unwrap();

        uninstall(
            "meilisearch",
            Some("meilisearch"),
            DatadirScope::Version,
            &"1.11".parse().unwrap(),
            &dirs,
            true,
        )
        .unwrap();

        assert!(!root.join("1.11").exists());
        assert!(!root.join("data-1.11").exists());
        assert!(
            !root.join("data-1.10").exists(),
            "orphan should be reclaimed"
        );
        assert!(root.join("1.12/bin/meilisearch").is_file());
        assert!(
            root.join("data-1.12").is_dir(),
            "live version data must survive"
        );
    }
}
