use super::*;
use axum::http::{Method, uri::Authority};

pub(super) const TOKEN_HEADER: &str = "x-csrf-token";

fn authority(value: &str) -> Option<Authority> {
    let authority: Authority = value.parse().ok()?;
    if value.contains('@')
        || authority.host().is_empty()
        || (authority.host() != authority.as_str() && authority.port_u16().is_none())
    {
        return None;
    }
    Some(authority)
}

fn same_authority(left: &Authority, right: &Authority) -> bool {
    left.host().eq_ignore_ascii_case(right.host())
        && left.port_u16().unwrap_or(80) == right.port_u16().unwrap_or(80)
}

fn trusted_origin(request: &Request) -> Option<()> {
    // The listener serves plain HTTP. Forwarding headers cannot change its scheme
    // or the authority supplied by the request target and Host.
    if request
        .uri()
        .scheme_str()
        .is_some_and(|scheme| scheme != "http")
    {
        return None;
    }
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let host = match hosts.next() {
        Some(value) => Some(authority(value.to_str().ok()?)?),
        None => None,
    };
    if hosts.next().is_some() {
        return None;
    }
    let target = match request.uri().authority() {
        Some(target) => Some(authority(target.as_str())?),
        None => None,
    };
    if let (Some(target), Some(host)) = (&target, &host)
        && !same_authority(target, host)
    {
        return None;
    }
    let expected = target.or(host)?;
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    let (scheme, source) = origins.next()?.to_str().ok()?.split_once("://")?;
    if scheme != "http" || origins.next().is_some() {
        return None;
    }
    same_authority(&expected, &authority(source)?).then_some(())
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
    trusted_origin(&request).ok_or(StatusCode::FORBIDDEN)?;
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
            assert_eq!(trusted_origin(&request).is_some(), accepted, "{origin}");
        }

        let absolute_target = Request::post("http://files.example:3000/login")
            .header(header::HOST, "other.files.example:3000")
            .header(header::ORIGIN, "http://other.files.example:3000")
            .body(Body::empty())
            .unwrap();
        assert!(trusted_origin(&absolute_target).is_none());

        let default_port = Request::post("/login")
            .header(header::HOST, "files.example:80")
            .header(header::ORIGIN, "http://files.example")
            .body(Body::empty())
            .unwrap();
        assert!(trusted_origin(&default_port).is_some());
    }
}
