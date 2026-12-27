//! The files of the page. They are in the program, and nothing is loaded from elsewhere.

use hyper::HeaderMap;
use hyper::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HeaderName, HeaderValue, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};

/// What the page may load and do. Everything that is not here is forbidden: other scripts, also those that somebody
/// manages to put into the page, pictures, frames, connections to elsewhere. `trusted-types` takes the functions away
/// that make HTML out of text.
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                      frame-ancestors 'none'; base-uri 'none'; form-action 'none'; \
                      require-trusted-types-for 'script'; trusted-types 'none'";

/// A file and its type.
pub fn file(path: &str) -> Option<(&'static str, &'static str)> {
    Some(match path {
        "/" => (include_str!("../page/index.html"), "text/html; charset=utf-8"),
        "/moat.js" => (include_str!("../page/moat.js"), "text/javascript; charset=utf-8"),
        "/terminal.js" => (include_str!("../page/terminal.js"), "text/javascript; charset=utf-8"),
        "/moat.css" => (include_str!("../page/moat.css"), "text/css; charset=utf-8"),
        _ => return None,
    })
}

/// These go with every answer.
pub fn protect(headers: &mut HeaderMap) {
    for (name, value) in [
        (CONTENT_SECURITY_POLICY, POLICY),
        (X_FRAME_OPTIONS, "DENY"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (REFERRER_POLICY, "no-referrer"),
        (CACHE_CONTROL, "no-store"),
        // Other websites get nothing of it, not even as a script or a window they have opened.
        (HeaderName::from_static("cross-origin-resource-policy"), "same-origin"),
        (HeaderName::from_static("cross-origin-opener-policy"), "same-origin"),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), geolocation=(), microphone=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What keeps the text of the agent from becoming more than text is that the scripts have no way to do that. The
    /// policy of the page forbids it, too, but not in every browser.
    #[test]
    fn nothing_in_the_page_makes_html_or_loads_something() {
        for path in ["/", "/moat.js", "/terminal.js", "/moat.css"] {
            let (text, _) = file(path).expect(path);
            for forbidden in [
                "innerHTML",
                "outerHTML",
                "insertAdjacent",
                "document.write",
                "eval(",
                "Function(",
                "srcdoc",
                "setAttribute",
                "javascript:",
                "http:",
                "https:",
                "@import",
                "url(",
                "<iframe",
                " style=",
                " onclick",
            ] {
                assert!(!text.contains(forbidden), "{path} has {forbidden}");
            }
        }
        assert!(file("/../Cargo.toml").is_none());
    }
}
