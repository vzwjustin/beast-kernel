//! Lexical secret-path classification.
//!
//! `secret_path` does not read the filesystem. Callers pass a workspace-relative
//! path. `\` is normalized to `/`. Empty and `.` components are dropped, and
//! `..` is resolved before the path is classified.

/// True when the normalized path ends with `.env`, `.pem`, or `id_rsa`, or
/// contains a `.ssh` or `.aws` component.
///
/// `.env` matches only that whole final component, so `notes.env` is not a
/// secret. `env.txt` is not a secret either.
#[must_use]
pub fn secret_path(relative: &str) -> bool {
    let components = normalized_components(relative);
    if components.iter().any(|component| matches!(component.as_str(), ".ssh" | ".aws")) {
        return true;
    }
    match components.last().map(String::as_str) {
        Some(".env" | "id_rsa") => true,
        Some(name) => name.ends_with(".pem"),
        None => false,
    }
}

fn normalized_components(relative: &str) -> Vec<String> {
    let mut components = Vec::new();
    for part in relative.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            let _ = components.pop();
            continue;
        }
        components.push(part.to_string());
    }
    components
}

#[cfg(test)]
mod tests {
    use super::secret_path;

    #[test]
    fn secret_suffixes_and_directories() {
        for path in [
            ".env",
            "app/.env",
            ".pem",
            "keys/server.pem",
            "cert.pem",
            "id_rsa",
            "home/id_rsa",
            ".ssh/config",
            "proj/.ssh/id_rsa",
            ".ssh",
            ".aws/credentials",
            "proj/.aws/config",
            "nested/.aws",
            r"app\.env",
            "./.env",
            "app/./.env",
            "app/../.env",
            ".ssh/../.env",
            "app/../../keys/server.pem",
        ] {
            assert!(secret_path(path), "{path}");
        }
    }

    #[test]
    fn ordinary_paths_are_not_secret() {
        for path in [
            "notes.env",
            "dir/notes.env",
            "env.txt",
            "src/lib.rs",
            "readme.md",
            ".env.local",
            "not.ssh/config",
            "not.aws/config",
            "myid_rsa",
            "id_rsa.pub",
            "file.pem.bak",
            ".ssh/../notes.txt",
            "env",
            "",
            ".",
            "..",
        ] {
            assert!(!secret_path(path), "{path}");
        }
    }
}
