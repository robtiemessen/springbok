//! Paths nobody may request, whether they are files or belong to an app.

use hyper::Uri;
use percent_encoding::percent_decode_str;

use crate::config::Error;

/// Patterns in lowercase, in which "*" stands for any characters.
#[derive(Clone, Default)]
pub struct Deny(Vec<Box<[u8]>>);

impl Deny {
    pub fn parse(list: &str) -> Result<Self, Error> {
        let patterns = list.split(',').map(str::trim).filter(|p| !p.is_empty()).map(|pattern| {
            if !pattern.starts_with(['/', '*']) {
                return Err(format!("DENY: {pattern:?} must start with / or *").into());
            }
            let pattern = if pattern.len() > 1 { pattern.trim_end_matches('/') } else { pattern };
            Ok(pattern.to_ascii_lowercase().into_bytes().into())
        });
        patterns.collect::<Result<_, _>>().map(Deny)
    }

    /// A match also covers everything below it, so "/x.php" includes "/x.php/y".
    pub fn matches(&self, uri: &Uri) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let mut path: Vec<u8> = percent_decode_str(uri.path()).map(|b| b.to_ascii_lowercase()).collect();
        // "//" reaches the same file as "/" in many apps.
        path.dedup_by(|a, b| *a == b'/' && *b == b'/');
        let ends = (1..path.len()).filter(|&i| path[i] == b'/').chain([path.len()]);
        ends.into_iter().any(|end| self.0.iter().any(|pattern| glob(pattern, &path[..end])))
    }
}

fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where to continue if the last "*" has to take one character more.
    let mut retry = None;
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            p += 1;
            retry = Some((p, t));
        } else if pattern.get(p) == Some(&text[t]) {
            p += 1;
            t += 1;
        } else if let Some((after, from)) = retry {
            retry = Some((after, from + 1));
            (p, t) = (after, from + 1);
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let deny = Deny::parse("/private/, /wp-content/uploads/*.php,*.bak,/a*b*c").unwrap();
        let denied = |path: &str| deny.matches(&path.parse().unwrap());
        for path in [
            "/private",
            "/private/",
            "/private/x/y",
            "/PRIVATE/x",
            "/%70rivate",
            "//private",
            "/wp-content/uploads/x.php",
            "/wp-content/uploads/2026/12/x.PHP",
            "/wp-content/uploads/x.php/photo.jpg",
            "/wp-content//uploads///x.php?a=b",
            "/wp-content/uploads/x.php/",
            "/old/site.bak",
            "/abc",
            "/axbbxc",
        ] {
            assert!(denied(path), "{path}");
        }
        for path in ["/", "/privately", "/x/private", "/wp-content/uploads/x.php.jpg", "/x.php", "/site.bak2", "/acb"] {
            assert!(!denied(path), "{path}");
        }
        assert!(Deny::parse("private").is_err());
        assert!(!Deny::parse("").unwrap().matches(&"/".parse().unwrap()));
    }
}
