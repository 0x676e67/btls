use std::path::{Path, PathBuf};

pub(crate) fn resolve_link_search_dir(
    bssl_dir: &Path,
    subdir: &str,
    msvc_lib_subdir: Option<&str>,
) -> PathBuf {
    let dir = if subdir.is_empty() {
        bssl_dir.to_path_buf()
    } else {
        bssl_dir.join(subdir)
    };
    let dir = msvc_lib_subdir
        .map(|s| dir.join(s))
        .filter(|d| d.is_dir())
        .unwrap_or(dir);
    dir.components().collect()
}

#[cfg(test)]
mod tests {
    use super::resolve_link_search_dir;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock before unix epoch")
                .as_nanos();
            let dir: PathBuf = std::env::temp_dir()
                .join(format!("btls-sys-{name}-{}-{nanos}", std::process::id()))
                .components()
                .collect();
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn empty_subdir_omits_trailing_separator() {
        let root = TempDir::new("empty-subdir");
        let resolved = resolve_link_search_dir(root.path(), "", Some("Debug"));

        assert_eq!(resolved.as_os_str(), root.path().as_os_str());
        let display = resolved.display().to_string();
        assert!(!display.ends_with(std::path::MAIN_SEPARATOR));
        assert!(!display.ends_with('/'));
    }

    #[test]
    fn strips_trailing_separators_from_bssl_dir() {
        let base = Path::new("out").join("build");
        let with_slash = PathBuf::from(format!("{}/", base.display()));
        assert_eq!(
            resolve_link_search_dir(&with_slash, "", None).as_os_str(),
            base.as_os_str()
        );

        #[cfg(windows)]
        {
            for (input, expected) in [
                (r"C:\out\build\", r"C:\out\build"),
                (r"C:\out\build\\", r"C:\out\build"),
                (r"C:/out/build/", r"C:\out\build"),
                (r"C:\out\build\.", r"C:\out\build"),
                (r"\\?\C:\out\build\", r"\\?\C:\out\build"),
            ] {
                let resolved = resolve_link_search_dir(Path::new(input), "", Some("Release"));
                assert_eq!(resolved.as_os_str(), std::ffi::OsStr::new(expected));
                let display = resolved.display().to_string();
                assert!(!display.ends_with('\\'), "{input} -> {display}");
                assert!(!display.ends_with('/'), "{input} -> {display}");
            }
        }
    }

    #[test]
    fn prefers_existing_msvc_lib_subdir() {
        let root = TempDir::new("msvc-subdir");
        let release = root.path().join("Release");
        fs::create_dir_all(&release).expect("create Release subdir");

        let resolved = resolve_link_search_dir(root.path(), "", Some("Release"));
        assert_eq!(resolved.as_os_str(), release.as_os_str());
        assert!(!resolved
            .display()
            .to_string()
            .ends_with(std::path::MAIN_SEPARATOR));

        let lib_dir = root.path().join("lib");
        let lib_release = lib_dir.join("Release");
        fs::create_dir_all(&lib_release).expect("create lib/Release subdir");
        let resolved_lib = resolve_link_search_dir(root.path(), "lib", Some("Release"));
        assert_eq!(resolved_lib.as_os_str(), lib_release.as_os_str());
        assert!(!resolved_lib
            .display()
            .to_string()
            .ends_with(std::path::MAIN_SEPARATOR));

        let file_root = TempDir::new("msvc-subdir-file");
        fs::write(file_root.path().join("Release"), b"").expect("create Release file");
        let fallback = resolve_link_search_dir(file_root.path(), "", Some("Release"));
        assert_eq!(fallback.as_os_str(), file_root.path().as_os_str());
    }
}
