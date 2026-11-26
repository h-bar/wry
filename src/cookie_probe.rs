// Copyright 2020-2026 Tauri Programme within The Commons Conservancy
// SPDX-License-Identifier: Apache-2.0
// SPDX-License-Identifier: MIT

//! Helpers for mobile WebView cookie stores (Android `CookieManager` and OpenHarmony
//! `ArkWeb_CookieManagerAPI`) that only expose URL-scoped `Cookie:` request headers on read and
//! URL-scoped `Set-Cookie:` headers on write.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use cookie::Cookie;
use http::Uri;

pub(crate) struct ParsedCookieUrl {
  pub scheme: String,
  pub host: String,
  pub path: String,
}

pub(crate) fn parse_http_url(url: &str) -> Option<ParsedCookieUrl> {
  let uri: Uri = url.parse().ok()?;
  let scheme = uri.scheme_str()?.to_ascii_lowercase();
  if scheme != "http" && scheme != "https" {
    return None;
  }
  let host = uri
    .host()?
    .trim_start_matches('[')
    .trim_end_matches(']')
    .to_ascii_lowercase();
  if host.is_empty() {
    return None;
  }
  let path = uri.path();
  let path = if path.is_empty() { "/" } else { path }.to_string();
  Some(ParsedCookieUrl { scheme, host, path })
}

pub(crate) fn is_registrable_domain_candidate(host: &str) -> bool {
  if host == "localhost" || host.ends_with(".localhost") || !host.contains('.') {
    return false;
  }
  if host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok() {
    return false;
  }
  true
}

/// Candidate domain suffixes with at least 2 labels, ordered from broadest (`example.com`) to
/// narrowest (`a.b.example.com`). Public suffixes (like `co.uk`) are safe to include when probing
/// Chromium-based stores because Chromium's CookieMonster never accepts cookies scoped to a public
/// suffix, so probing `shadow-probe.co.uk` simply returns empty.
pub(crate) fn domain_suffixes_broadest_first(host: &str) -> Vec<&str> {
  if !is_registrable_domain_candidate(host) {
    return Vec::new();
  }
  let mut suffixes: Vec<&str> = Vec::new();
  let mut rest = host;
  loop {
    if rest.contains('.') {
      suffixes.push(rest);
    }
    match rest.split_once('.') {
      Some((_, tail)) if tail.contains('.') => rest = tail,
      _ => break,
    }
  }
  suffixes.reverse();
  suffixes
}

pub(crate) fn parse_cookie_header(raw: &str) -> Vec<Cookie<'static>> {
  raw
    .split(';')
    .filter_map(|part| {
      let trimmed = part.trim();
      if trimmed.is_empty() {
        return None;
      }
      Cookie::parse(trimmed.to_string())
        .map(Cookie::into_owned)
        .ok()
    })
    .collect()
}

/// Read cookies for `url` and recover host-only (`domain() == None`) vs domain-scoped
/// (`domain() == Some(base_domain)`) attribution by probing synthetic sibling subdomains in the
/// local WebView cookie store (in-memory lookup, zero network I/O).
pub(crate) fn cookies_for_url_with_probe(
  url: &str,
  mut fetch_raw: impl FnMut(&str) -> Option<String>,
) -> Option<Vec<Cookie<'static>>> {
  let raw = fetch_raw(url)?;
  let mut cookies = parse_cookie_header(&raw);
  if cookies.is_empty() {
    return Some(cookies);
  }

  let Some(parsed) = parse_http_url(url) else {
    return Some(cookies);
  };
  let is_https = parsed.scheme == "https";
  let suffixes = domain_suffixes_broadest_first(&parsed.host);

  let mut matched_domain: HashMap<(String, String), String> = HashMap::new();
  for suffix in suffixes {
    let probe_url = format!("{}://shadow-probe.{}{}", parsed.scheme, suffix, parsed.path);
    let Some(probe_raw) = fetch_raw(&probe_url) else {
      continue;
    };
    if probe_raw.trim().is_empty() {
      continue;
    }
    for c in parse_cookie_header(&probe_raw) {
      matched_domain
        .entry((c.name().to_string(), c.value().to_string()))
        .or_insert_with(|| suffix.to_string());
    }
  }

  for c in &mut cookies {
    let name = c.name().to_string();
    let value = c.value().to_string();
    if name.starts_with("__Host-") {
      c.unset_domain();
      c.set_path("/");
      c.set_secure(true);
      continue;
    }
    if let Some(dom) = matched_domain.get(&(name.clone(), value)) {
      c.set_domain(dom.clone());
    } else {
      c.unset_domain();
    }
    if is_https || name.starts_with("__Secure-") {
      c.set_secure(true);
    }
  }

  Some(cookies)
}

/// Build the target URL and RFC 6265 `Set-Cookie` header string for `set_cookie_for_url`.
/// Preserves host-only semantics when `cookie.domain()` is `None`.
pub(crate) fn format_set_cookie_for_url(
  url: &str,
  cookie: &Cookie<'_>,
) -> Option<(String, String)> {
  let parsed = parse_http_url(url)?;
  let mut c = cookie.clone().into_owned();
  if c.name().starts_with("__Host-") {
    c.unset_domain();
    c.set_path("/");
    c.set_secure(true);
  } else {
    if c.path().is_none() {
      c.set_path("/");
    }
    if c.name().starts_with("__Secure-") {
      c.set_secure(true);
    }
  }
  let scheme = if c.secure() == Some(true) {
    "https"
  } else {
    parsed.scheme.as_str()
  };
  let target_url = format!("{scheme}://{}{}", parsed.host, parsed.path);
  Some((target_url, c.to_string()))
}

fn candidate_paths(url_path: &str) -> Vec<String> {
  let mut paths = vec!["/".to_string()];
  let trimmed = url_path.trim_end_matches('/');
  if !trimmed.is_empty() {
    let mut acc = String::new();
    for seg in trimmed.split('/').skip(1) {
      acc.push('/');
      acc.push_str(seg);
      if !paths.contains(&acc) {
        paths.push(acc.clone());
      }
    }
  }
  paths
}

/// Generate `(target_url, expired_set_cookie_line)` pairs that expire every host-only and
/// parent-domain-scoped variant of `cookie_names` matching `url`.
pub(crate) fn deletion_directives_for_url(
  url: &str,
  cookie_names: &[String],
) -> Vec<(String, String)> {
  let Some(parsed) = parse_http_url(url) else {
    return Vec::new();
  };
  let mut seen_names = HashSet::new();
  let mut directives = Vec::new();
  let paths = candidate_paths(&parsed.path);
  let suffixes = domain_suffixes_broadest_first(&parsed.host);

  for raw_name in cookie_names {
    let name = raw_name.trim();
    if name.is_empty() || !seen_names.insert(name.to_string()) {
      continue;
    }
    if name.starts_with("__Host-") {
      let https_root = format!("https://{}/", parsed.host);
      directives.push((
        https_root.clone(),
        format!("{name}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; Secure"),
      ));
      directives.push((
        https_root,
        format!(
          "{name}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; Secure; HttpOnly"
        ),
      ));
      continue;
    }

    for path in &paths {
      let host_url = format!("{}://{}{}", parsed.scheme, parsed.host, path);
      directives.push((
        host_url.clone(),
        format!("{name}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path={path}"),
      ));
      let https_host_url = format!("https://{}{}", parsed.host, path);
      directives.push((
        https_host_url.clone(),
        format!(
          "{name}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path={path}; Secure; HttpOnly"
        ),
      ));

      for suffix in &suffixes {
        directives.push((
          host_url.clone(),
          format!(
            "{name}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path={path}; Domain=.{suffix}"
          ),
        ));
        directives.push((
          https_host_url.clone(),
          format!(
            "{name}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path={path}; Domain=.{suffix}; Secure; HttpOnly"
          ),
        ));
      }
    }
  }

  directives
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn distinguishes_domain_scoped_and_host_only_cookies_on_apex_and_subdomains() {
    let cookies = cookies_for_url_with_probe("https://jmcomic-zzz.one/album/1", |u| match u {
      "https://jmcomic-zzz.one/album/1" => Some("cf_clearance=clear1; session=host1".into()),
      "https://shadow-probe.jmcomic-zzz.one/album/1" => Some("cf_clearance=clear1".into()),
      _ => Some(String::new()),
    })
    .unwrap();

    assert_eq!(cookies.len(), 2);
    assert_eq!(cookies[0].name(), "cf_clearance");
    assert_eq!(cookies[0].domain(), Some("jmcomic-zzz.one"));
    assert_eq!(cookies[0].secure(), Some(true));

    assert_eq!(cookies[1].name(), "session");
    assert_eq!(cookies[1].domain(), None);
    assert_eq!(cookies[1].secure(), Some(true));
  }

  #[test]
  fn handles_multi_part_public_suffixes_and_cookie_prefixes() {
    let cookies = cookies_for_url_with_probe("https://www.bbc.co.uk/news", |u| match u {
      "https://www.bbc.co.uk/news" => {
        Some("uk_wide=1; sub_wide=2; __Host-csrf=h1; www_only=3".into())
      }
      // Public suffix `.co.uk` never holds cookies in Chromium's CookieMonster.
      "https://shadow-probe.co.uk/news" => Some(String::new()),
      "https://shadow-probe.bbc.co.uk/news" => Some("uk_wide=1".into()),
      "https://shadow-probe.www.bbc.co.uk/news" => Some("uk_wide=1; sub_wide=2".into()),
      _ => Some(String::new()),
    })
    .unwrap();

    let by_name: HashMap<_, _> = cookies.iter().map(|c| (c.name(), c)).collect();
    assert_eq!(by_name["uk_wide"].domain(), Some("bbc.co.uk"));
    assert_eq!(by_name["sub_wide"].domain(), Some("www.bbc.co.uk"));
    assert_eq!(by_name["__Host-csrf"].domain(), None);
    assert_eq!(by_name["__Host-csrf"].path(), Some("/"));
    assert_eq!(by_name["__Host-csrf"].secure(), Some(true));
    assert_eq!(by_name["www_only"].domain(), None);
  }

  #[test]
  fn formats_host_only_and_prefixed_set_cookies_without_forcing_domain() {
    let c = Cookie::new("session", "abc");
    let (url, line) = format_set_cookie_for_url("https://poi6.net/login", &c).unwrap();
    assert_eq!(url, "https://poi6.net/login");
    assert!(!line.contains("Domain="));
    assert!(line.contains("Path=/"));

    let mut host_prefixed = Cookie::new("__Host-id", "xyz");
    host_prefixed.set_domain("poi6.net");
    let (url2, line2) = format_set_cookie_for_url("http://poi6.net/sub", &host_prefixed).unwrap();
    assert_eq!(url2, "https://poi6.net/sub");
    assert!(!line2.contains("Domain="));
    assert!(line2.contains("Path=/"));
    assert!(line2.contains("Secure"));
  }

  #[test]
  fn generates_deletion_directives_for_host_and_parent_domains() {
    let dirs = deletion_directives_for_url(
      "https://www.youtube.com/feed",
      &["SAPISID".to_string(), "__Host-GAPS".to_string()],
    );
    assert!(
      dirs
        .iter()
        .any(|(u, v)| u.starts_with("https://www.youtube.com/")
          && v.contains("SAPISID=;")
          && !v.contains("Domain="))
    );
    assert!(
      dirs
        .iter()
        .any(|(_, v)| v.contains("SAPISID=;") && v.contains("Domain=.youtube.com"))
    );
    assert!(
      dirs
        .iter()
        .any(|(_, v)| v.contains("SAPISID=;") && v.contains("Domain=.www.youtube.com"))
    );
    assert!(
      dirs
        .iter()
        .filter(|(_, v)| v.starts_with("__Host-GAPS=;"))
        .all(|(_, v)| !v.contains("Domain=") && v.contains("Path=/") && v.contains("Secure"))
    );
  }
}
