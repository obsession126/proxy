use hyper::server::conn::AddrStream;
use hyper::server::Server;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Method, Request, Response, Uri};

use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;

use chrono::{DateTime, Local, SecondsFormat, Utc};
use dotenvy::dotenv;
use std::convert::Infallible;
use std::time::Instant;

const TELEMETRY_STREAM: &str = "proxy:telemetry:v1";
const INTERNAL_REQUEST_HEADER: &str = "x-session-guard-internal";

fn log_line(msg: &str) {
    let now = Local::now().format("%Y-%m-%d %H:%M:%S");
    println!("[{}] {}", now, msg);
}

#[tokio::main]
async fn main() {
    dotenv().ok();

    let redis_url = std::env::var("REDIS_URL").unwrap_or("redis://127.0.0.1/".into());
    let redis_client = redis::Client::open(redis_url).expect("Invalid Redis URL");

    let addr = ([127, 0, 0, 1], 8080).into();

    let make_service = make_service_fn(move |_conn: &AddrStream| {
        let redis_client = redis_client.clone();
        async move {
            Ok::<_, Infallible>(service_fn(move |req: Request<Body>| {
                let redis_client = redis_client.clone();
                async move {
                    match redis_client.get_multiplexed_async_connection().await {
                        Ok(mut redis_conn) => proxy(req, &mut redis_conn).await,
                        Err(error) => {
                            log_line(&format!("Redis connection failed: {}", error));
                            Ok(Response::builder()
                                .status(503)
                                .body(Body::from("Telemetry store unavailable"))
                                .unwrap())
                        }
                    }
                }
            }))
        }
    });

    println!("Proxy listening on http://{}", addr);
    Server::bind(&addr).serve(make_service).await.unwrap();
}

async fn proxy(
    req: Request<Body>,
    redis_conn: &mut redis::aio::MultiplexedConnection,
) -> Result<Response<Body>, Infallible> {
    let request_started = Instant::now();
    let timestamp: DateTime<Utc> = Utc::now();
    let timestamp_text = timestamp.to_rfc3339_opts(SecondsFormat::Millis, true);
    let internal_request = req
        .headers()
        .get(INTERNAL_REQUEST_HEADER)
        .and_then(|value| value.to_str().ok())
        == Some("1");
    let host = req
        .headers()
        .get("host")
        .and_then(|h: &hyper::header::HeaderValue| h.to_str().ok())
        .or_else(|| req.uri().authority().map(|authority| authority.as_str()))
        .unwrap_or("-")
        .to_string();
    let ua = req
        .headers()
        .get("user-agent")
        .and_then(|v: &hyper::header::HeaderValue| v.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let declared_content_length = req
        .headers()
        .get("content-length")
        .and_then(|s: &hyper::header::HeaderValue| s.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|length| *length >= 0);
    let accept_language = req
        .headers()
        .get("accept-language")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("-")
        .to_string();

    let method = req.method().as_str().to_string();
    let uri_path = if req.method() == Method::CONNECT {
        String::new()
    } else {
        req.uri().path().to_string()
    };

    if req.method() == Method::CONNECT {
        let response = handle_connect(req).await?;
        if !internal_request {
            record_telemetry(
                redis_conn,
                &timestamp_text,
                &method,
                &uri_path,
                &host,
                declared_content_length,
                &ua,
                &accept_language,
                request_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                response.status().as_u16(),
            )
            .await;
        }
        return Ok(response);
    }

    let client = Client::new();
    let uri = if req.uri().scheme().is_some() {
        req.uri().clone()
    } else {
        let host_header = match req.headers().get("host") {
            Some(h) => h.to_str().unwrap(),
            None => {
                return Ok(Response::builder()
                    .status(400)
                    .body(Body::from("No Host header"))
                    .unwrap())
            }
        };
        format!("http://{}{}", host_header, req.uri())
            .parse::<Uri>()
            .unwrap()
    };

    let mut new_req = Request::builder().method(req.method()).uri(uri);
    for (k, v) in req.headers() {
        if k.as_str() != INTERNAL_REQUEST_HEADER {
            new_req = new_req.header(k, v);
        }
    }
    let new_req = new_req.body(req.into_body()).unwrap();

    let response = match client.request(new_req).await {
        Ok(resp) => resp,
        Err(e) => {
            log_line(&format!("HTTP error: {}", e));
            Response::builder()
                .status(502)
                .body(Body::from("Bad Gateway"))
                .unwrap()
        }
    };
    if !internal_request {
        record_telemetry(
            redis_conn,
            &timestamp_text,
            &method,
            &uri_path,
            &host,
            declared_content_length,
            &ua,
            &accept_language,
            request_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            response.status().as_u16(),
        )
        .await;
    }
    Ok(response)
}

async fn record_telemetry(
    redis_conn: &mut redis::aio::MultiplexedConnection,
    timestamp: &str,
    method: &str,
    uri: &str,
    host: &str,
    content_length: Option<i64>,
    user_agent: &str,
    accept_language: &str,
    duration_ms: u64,
    status: u16,
) {
    let content_length_value = content_length.map_or_else(String::new, |length| length.to_string());
    let result: redis::RedisResult<String> = redis::cmd("XADD")
        .arg(TELEMETRY_STREAM)
        .arg("MAXLEN")
        .arg("~")
        .arg(5000)
        .arg("*")
        .arg("timestamp")
        .arg(timestamp)
        .arg("method")
        .arg(method)
        .arg("uri")
        .arg(uri)
        .arg("host")
        .arg(host)
        .arg("content_length")
        .arg(content_length_value)
        .arg("user_agent")
        .arg(user_agent)
        .arg("accept_language")
        .arg(accept_language)
        .arg("duration_ms")
        .arg(duration_ms)
        .arg("status")
        .arg(status)
        .query_async(redis_conn)
        .await;
    if let Err(error) = result {
        log_line(&format!("Live telemetry write failed: {}", error));
    }
}

async fn handle_connect(req: Request<Body>) -> Result<Response<Body>, Infallible> {
    let authority = req.uri().authority().unwrap().to_string();
    let start = std::time::Instant::now();
    log_line(&format!("HTTPS CONNECT {}", authority));

    let mut server = match TcpStream::connect(&authority).await {
        Ok(s) => s,
        Err(e) => {
            log_line(&format!("CONNECT FAILED {} | {}", authority, e));
            return Ok(Response::builder()
                .status(502)
                .body(Body::from("Cannot connect"))
                .unwrap());
        }
    };

    let response = Response::builder().status(200).body(Body::empty()).unwrap();

    tokio::spawn(async move {
        if let Ok(mut upgraded) = hyper::upgrade::on(req).await {
            if let Ok((_from_client, _from_server)) =
                copy_bidirectional(&mut upgraded, &mut server).await
            {
                let dur = start.elapsed().as_secs_f32();
                log_line(&format!("HTTPS CLOSED {} | {:.2}s", authority, dur));
            }
        }
    });

    Ok(response)
}
