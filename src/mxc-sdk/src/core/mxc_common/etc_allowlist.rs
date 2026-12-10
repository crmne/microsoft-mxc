// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The entries under `/etc` the Linux backends share with every sandbox.
//!
//! `/etc` is not shared whole. Containers routinely mount secrets there that
//! belong to the user who starts the sandbox (`/etc/<app>/` configuration with
//! database passwords, cloud credentials, Docker and Kubernetes secrets), and a
//! sandbox runs as that same user, so file permissions do not keep it out.
//! Only the entries below are shared, each because programs need it to start,
//! resolve names, verify TLS, or render text. Anything else under `/etc` is
//! absent from the sandbox, and a caller that needs more lists it in
//! `readonlyPaths` (`/etc` itself restores the whole directory).
//!
//! Each entry is a path relative to `/etc`. A `*` in the last component
//! matches any run of characters in one directory entry's name, for
//! configuration directories named after a version (`java-21-openjdk`).
//!
//! Left out on purpose, because operators keep secrets in them or they
//! identify the host: `shadow`, `gshadow`, `sudoers`, `ssh/`, `ssl/private`,
//! `pki/tls/private`, `pki/entitlement`, `machine-id`, `environment`,
//! `profile`, `profile.d/`, `bash.bashrc`, `default/` (other than `locale`),
//! `gitconfig`, `pip.conf`, `npmrc`, `xdg/`, `fstab`, `krb5.conf`, and
//! `ld.so.preload`.

use std::path::Path;

/// Paths relative to `/etc` shared read-only with every sandbox.
pub const ETC_ALLOWLIST: &[&str] = &[
    // The dynamic linker's cache of library locations (every dynamic binary).
    "ld.so.cache",
    // The configuration the cache is built from (`ldconfig -p`, `ldd`).
    "ld.so.conf",
    "ld.so.conf.d",
    // User and group names for `id`, `ls -l`, `getpwuid` (Python's `pwd`,
    // Node's `os.userInfo`, git, ssh). Password hashes live in `shadow`.
    "passwd",
    "group",
    // Which sources answer name, user, and host lookups (glibc NSS).
    "nsswitch.conf",
    // Resolver behaviour and address ordering (`getaddrinfo`).
    "host.conf",
    "gai.conf",
    // Static names, the resolver, and this host's name. `hosts` and
    // `resolv.conf` are what the proxy and resolver pins replace.
    "hosts",
    "resolv.conf",
    "hostname",
    // Protocol and port names (`getservbyname`, Python's `socket`).
    "protocols",
    "services",
    // The local time zone, usually a link into /usr/share/zoneinfo.
    "localtime",
    "timezone",
    // Locale aliases and the default locale (glibc, Debian, systemd).
    "locale.alias",
    "locale.conf",
    "default/locale",
    // TLS trust: OpenSSL's configuration and the CA bundles every distro
    // keeps here (Debian `ssl/certs`, Arch `ca-certificates`, Fedora `pki`).
    // Private keys (`ssl/private`, `pki/tls/private`) stay out.
    "ssl/certs",
    "ssl/cert.pem",
    "ssl/openssl.cnf",
    "ssl/ct_log_list.cnf",
    "ca-certificates",
    "ca-certificates.conf",
    "pki/ca-trust",
    "pki/java",
    "pki/tls/certs",
    "pki/tls/cert.pem",
    "pki/tls/openssl.cnf",
    "pki/tls/ct_log_list.cnf",
    // Fedora's OpenSSL configuration includes its crypto policy.
    "crypto-policies",
    // GnuTLS's system configuration (ffmpeg, LibreOffice, poppler).
    "gnutls",
    // Debian's command alternatives: /usr/bin/awk, java, and others link here.
    "alternatives",
    // Font configuration (fontconfig, so LibreOffice, ImageMagick, Pango).
    "fonts",
    // File types by extension (Python's `mimetypes`) and by content (`file`).
    "mime.types",
    "magic",
    // Paper sizes (libpaper: LibreOffice, poppler).
    "papersize",
    "paperspecs",
    // ImageMagick's configuration, including its security policy.
    "ImageMagick-*",
    // LibreOffice's bootstrap files and registry, linked from /usr/lib.
    "libreoffice",
    // Java's configuration and CA store, linked from the JDK under /usr/lib.
    "java",
    "java-openjdk",
    "java-*-openjdk",
    // Debian's Python links `sitecustomize.py` here.
    "python3",
    "python3.*",
    // Colour names, linked from /usr/share/X11 (ImageMagick, Tk).
    "X11/rgb.txt",
    // The terminal database's local overrides and readline's key bindings.
    "terminfo",
    "inputrc",
    // The distribution's identity (`platform`, `lsb_release`, installers).
    "os-release",
    "lsb-release",
    "debian_version",
    "alpine-release",
    "arch-release",
    "fedora-release",
    "redhat-release",
    "system-release",
    // The mount table, a link into /proc (`df`, `mount`).
    "mtab",
];

/// How one allowlisted entry reaches the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtcEntryKind {
    /// Shared read-only as it is: a file or a directory with its contents.
    Share,
    /// A symlink, recreated with the same target and never followed, so the
    /// sandbox sees the link and only what its target already shares.
    Link(String),
}

/// One allowlisted entry present on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtcEntry {
    /// The path relative to `/etc`.
    pub name: String,
    pub kind: EtcEntryKind,
}

impl EtcEntry {
    /// The absolute path, inside the sandbox and on the host.
    pub fn path(&self) -> String {
        format!("/etc/{}", self.name)
    }
}

/// Every literal entry as [`EtcEntryKind::Share`], without looking at the
/// host. Patterns are left out, since only the host can expand them.
pub fn literal_entries() -> Vec<EtcEntry> {
    ETC_ALLOWLIST
        .iter()
        .filter(|name| !name.contains('*'))
        .map(|name| EtcEntry {
            name: (*name).to_string(),
            kind: EtcEntryKind::Share,
        })
        .collect()
}

/// The allowlisted entries present under the host's `/etc`.
pub fn host_entries() -> Vec<EtcEntry> {
    entries_in(Path::new("/etc"))
}

/// The allowlisted entries present under `etc`, with patterns expanded and
/// symlinks recorded as links.
///
/// A symlink is recorded as a link only when no directory above it inside
/// `etc` is a symlink too; otherwise its target text would be read against
/// the wrong directory, so it is shared as what it reaches instead.
pub fn entries_in(etc: &Path) -> Vec<EtcEntry> {
    let mut out = Vec::new();
    for pattern in ETC_ALLOWLIST {
        for name in expand(etc, pattern) {
            let path = etc.join(&name);
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let kind = if metadata.file_type().is_symlink() && !has_linked_parent(etc, &name) {
                match std::fs::read_link(&path) {
                    Ok(target) => match target.to_str() {
                        Some(target) => EtcEntryKind::Link(target.to_string()),
                        None => continue,
                    },
                    Err(_) => continue,
                }
            } else {
                EtcEntryKind::Share
            };
            out.push(EtcEntry { name, kind });
        }
    }
    out
}

/// The names `pattern` matches under `etc`: itself when it has no `*`, else
/// every entry of its directory whose name fits around the `*`.
fn expand(etc: &Path, pattern: &str) -> Vec<String> {
    let (dir, leaf) = match pattern.rsplit_once('/') {
        Some((dir, leaf)) => (Some(dir), leaf),
        None => (None, pattern),
    };
    let Some((prefix, suffix)) = leaf.split_once('*') else {
        return vec![pattern.to_string()];
    };
    let parent = dir.map_or_else(|| etc.to_path_buf(), |dir| etc.join(dir));
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name.len() > prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix)
        })
        .map(|name| match dir {
            Some(dir) => format!("{dir}/{name}"),
            None => name,
        })
        .collect();
    names.sort();
    names
}

/// Whether a directory between `etc` and `name` is a symlink.
fn has_linked_parent(etc: &Path, name: &str) -> bool {
    let mut path = etc.to_path_buf();
    let mut components = name.split('/').peekable();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            return false;
        }
        path.push(component);
        if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn names(entries: &[EtcEntry]) -> Vec<&str> {
        entries.iter().map(|entry| entry.name.as_str()).collect()
    }

    #[test]
    fn only_allowlisted_entries_that_exist_are_listed() {
        let etc = tempfile::tempdir().unwrap();
        fs::write(etc.path().join("passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        fs::create_dir_all(etc.path().join("google-cloud")).unwrap();
        fs::write(etc.path().join("google-cloud/key.json"), "{}").unwrap();
        fs::write(etc.path().join("myapp.conf"), "password=1").unwrap();

        let entries = entries_in(etc.path());
        assert_eq!(names(&entries), vec!["passwd"]);
        assert_eq!(entries[0].kind, EtcEntryKind::Share);
        assert_eq!(entries[0].path(), "/etc/passwd");
    }

    #[test]
    fn a_private_key_directory_beside_shared_certificates_is_left_out() {
        let etc = tempfile::tempdir().unwrap();
        fs::create_dir_all(etc.path().join("ssl/certs")).unwrap();
        fs::create_dir_all(etc.path().join("ssl/private")).unwrap();
        fs::write(etc.path().join("ssl/openssl.cnf"), "").unwrap();

        let entries = entries_in(etc.path());
        assert_eq!(names(&entries), vec!["ssl/certs", "ssl/openssl.cnf"]);
    }

    #[test]
    fn a_symlink_is_kept_as_a_link_with_its_own_target() {
        let etc = tempfile::tempdir().unwrap();
        symlink(
            "../run/systemd/resolve/stub-resolv.conf",
            etc.path().join("resolv.conf"),
        )
        .unwrap();
        symlink(
            "/usr/share/zoneinfo/Europe/Berlin",
            etc.path().join("localtime"),
        )
        .unwrap();

        let entries = entries_in(etc.path());
        assert!(entries.contains(&EtcEntry {
            name: "resolv.conf".into(),
            kind: EtcEntryKind::Link("../run/systemd/resolve/stub-resolv.conf".into()),
        }));
        assert!(entries.contains(&EtcEntry {
            name: "localtime".into(),
            kind: EtcEntryKind::Link("/usr/share/zoneinfo/Europe/Berlin".into()),
        }));
    }

    #[test]
    fn an_entry_beneath_a_linked_directory_is_shared_as_what_it_reaches() {
        let etc = tempfile::tempdir().unwrap();
        fs::create_dir_all(etc.path().join("real/certs")).unwrap();
        symlink("real", etc.path().join("ssl")).unwrap();
        let entries = entries_in(etc.path());
        assert!(entries.contains(&EtcEntry {
            name: "ssl/certs".into(),
            kind: EtcEntryKind::Share,
        }));
    }

    #[test]
    fn patterns_match_versioned_directories_only() {
        let etc = tempfile::tempdir().unwrap();
        for dir in [
            "java-21-openjdk",
            "java-17-openjdk",
            "java-openjdk",
            "javascript",
            "python3.13",
            "python3",
            "ImageMagick-7",
        ] {
            fs::create_dir_all(etc.path().join(dir)).unwrap();
        }
        let entries = entries_in(etc.path());
        let mut listed = names(&entries);
        listed.sort();
        assert_eq!(
            listed,
            vec![
                "ImageMagick-7",
                "java-17-openjdk",
                "java-21-openjdk",
                "java-openjdk",
                "python3",
                "python3.13",
            ]
        );
    }

    #[test]
    fn the_io_free_view_lists_every_literal_entry_and_no_pattern() {
        let literal = literal_entries();
        assert!(literal.iter().all(|entry| !entry.name.contains('*')));
        assert!(literal.iter().any(|entry| entry.name == "ld.so.cache"));
        assert!(literal
            .iter()
            .all(|entry| entry.kind == EtcEntryKind::Share));
    }

    #[test]
    fn secret_bearing_entries_are_never_allowlisted() {
        for forbidden in [
            "shadow",
            "gshadow",
            "sudoers",
            "ssh",
            "ssl",
            "ssl/private",
            "pki",
            "pki/tls",
            "pki/tls/private",
            "machine-id",
            "environment",
            "profile",
            "profile.d",
            "default",
            "gitconfig",
            "pip.conf",
            "xdg",
            "ld.so.preload",
        ] {
            assert!(
                !ETC_ALLOWLIST.contains(&forbidden),
                "{forbidden} must not be shared with every sandbox"
            );
        }
        for entry in ETC_ALLOWLIST {
            assert!(!entry.starts_with('/') && !entry.contains(".."), "{entry}");
        }
    }
}
