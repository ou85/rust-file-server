use super::*;
use crate::config::{PublicOrigin, parse_authority};
use axum::http::{Method, uri::Authority};
use std::net::Ipv6Addr;

pub(super) const TOKEN_HEADER: &str = "x-csrf-token";

fn same_authority(left: &Authority, right: &Authority, default_port: u16) -> bool {
    fn ipv6(host: &str) -> Option<Ipv6Addr> {
        host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
    }
    let same_host = left.host().eq_ignore_ascii_case(right.host())
        || ipv6(left.host()).is_some_and(|ip| Some(ip) == ipv6(right.host()));
    same_host && left.port_u16().unwrap_or(default_port) == right.port_u16().unwrap_or(default_port)
}

fn trusted_origin(request: &Request, public_origin: Option<&PublicOrigin>) -> Option<()> {
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    let (scheme, source) = origins.next()?.to_str().ok()?.split_once("://")?;
    let source = parse_authority(source)?;
    if origins.next().is_some() {
        return None;
    }
    if let Some(origin) = public_origin {
        return (scheme == "https" && same_authority(origin.authority(), &source, 443))
            .then_some(());
    }

    // The listener serves plain HTTP. Forwarding headers cannot change its scheme
    // or the authority supplied by the request target and Host.
    if request
        .uri()
        .scheme_str()
        .is_some_and(|scheme| scheme != "http")
        || scheme != "http"
    {
        return None;
    }
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let host = match hosts.next() {
        Some(value) => Some(parse_authority(value.to_str().ok()?)?),
        None => None,
    };
    if hosts.next().is_some() {
        return None;
    }
    let target = match request.uri().authority() {
        Some(target) => Some(parse_authority(target.as_str())?),
        None => None,
    };
    if let (Some(target), Some(host)) = (&target, &host)
        && !same_authority(target, host, 80)
    {
        return None;
    }
    same_authority(&target.or(host)?, &source, 80).then_some(())
}

pub(super) async fn protect(
    State(service): State<Service>,
    jar: CookieJar,
    request: Request,
    next: Next,
) -> HttpResult<Response> {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return Ok(next.run(request).await);
    }
    trusted_origin(&request, service.public_origin.as_ref()).ok_or(StatusCode::FORBIDDEN)?;
    if service.gate.phase() != Phase::Unlocked {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if !matches!(request.uri().path(), "/login" | "/experimental/login") {
        let session = jar
            .get(service.cookie_name)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let mut tokens = request.headers().get_all(TOKEN_HEADER).iter();
        let supplied = tokens.next().ok_or(StatusCode::FORBIDDEN)?;
        if tokens.next().is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
        if !service
            .gate
            .sessions
            .valid_csrf(session.value(), supplied.as_bytes())
            .ok_or(StatusCode::UNAUTHORIZED)?
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(next.run(request).await)
}

pub(super) fn page(template: &str, token: &str) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(template.replace("{{CSRF_TOKEN}}", token)),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_must_match_transport_scheme_host_and_port() {
        for (origin, accepted) in [
            ("http://files.example:3000", true),
            ("http://FILES.EXAMPLE:3000", true),
            ("http://files.example", false),
            ("http://files.example:3001", false),
            ("https://files.example:3000", false),
            ("http://other.files.example:3000", false),
            ("http://files.example:3000/path", false),
            ("http://user@files.example:3000", false),
            ("null", false),
        ] {
            let request = Request::post("/files/upload")
                .header(header::HOST, "files.example:3000")
                .header(header::ORIGIN, origin)
                .header("Forwarded", "host=other.files.example:3000;proto=https")
                .header("X-Forwarded-Host", "other.files.example:3000")
                .header("X-Forwarded-Proto", "https")
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                trusted_origin(&request, None).is_some(),
                accepted,
                "{origin}"
            );
        }

        let absolute_target = Request::post("http://files.example:3000/login")
            .header(header::HOST, "other.files.example:3000")
            .header(header::ORIGIN, "http://other.files.example:3000")
            .body(Body::empty())
            .unwrap();
        assert!(trusted_origin(&absolute_target, None).is_none());

        let default_port = Request::post("/login")
            .header(header::HOST, "files.example:80")
            .header(header::ORIGIN, "http://files.example")
            .body(Body::empty())
            .unwrap();
        assert!(trusted_origin(&default_port, None).is_some());
    }
}
