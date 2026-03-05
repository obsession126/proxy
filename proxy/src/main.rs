use hyper::{Body, Client, Method, Request, Response, Uri};
use hyper::server::Server;
use hyper::service::{make_service_fn, service_fn};
use hyper::server::conn::AddrStream;

use tokio::net::TcpStream;
use tokio::io::copy_bidirectional;

use chrono::{DateTime, Utc, Local, Datelike};
use sqlx::PgPool;
use std::{convert::Infallible, net::SocketAddr};
use redis::AsyncCommands;
use serde_json::json;
use dotenvy::dotenv;

fn log_line(msg: &str) {
    let now = Local::now().format("%Y-%m-%d %H:%M:%S");
    println!("[{}] {}", now, msg);
}

#[tokio::main]
async fn main() {
    dotenv().ok();

    let db_url = std::env::var("DATABASE_URL").expect("DATABASE_URL not set");
    let db = PgPool::connect(&db_url).await.expect("DB connect failed");

    let redis_url = std::env::var("REDIS_URL").unwrap_or("redis://127.0.0.1/".into());
    let redis_client = redis::Client::open(redis_url).expect("Invalid Redis URL");

    let addr = ([127, 0, 0, 1], 8080).into();

    let make_service = make_service_fn(move |conn: &AddrStream| {
        let remote_addr = conn.remote_addr();
        let db = db.clone();
        let redis_client = redis_client.clone();
        async move {
            Ok::<_, Infallible>(service_fn(move |req: Request<Body>| {
                let db = db.clone();
                let remote_addr = remote_addr;
                let redis_client = redis_client.clone();
                async move {
                    let mut redis_conn = redis_client
                        .get_multiplexed_async_connection()
                        .await
                        .expect("Redis connection failed");
                    proxy(req, db, &mut redis_conn, remote_addr).await
                }
            }))
        }
    });

    println!("Proxy listening on http://{}", addr);
    Server::bind(&addr)
        .serve(make_service)
        .await
        .unwrap();
}


async fn proxy(
    req: Request<Body>,
    db: PgPool,
    redis_conn: &mut redis::aio::MultiplexedConnection,
    remote_addr: SocketAddr,
) -> Result<Response<Body>, Infallible> {
    let client_ip = req.headers()
        .get("x-forwarded-for")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| remote_addr.ip().to_string());
    let host = req
        .headers()
        .get("host")
        .and_then(|h: &hyper::header::HeaderValue| h.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let ua = req
        .headers()
        .get("user-agent")
        .and_then(|v: &hyper::header::HeaderValue| v.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let len = req
        .headers()
        .get("content-length")
        .and_then(|s: &hyper::header::HeaderValue| s.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);

    let timestamp: DateTime<Utc> = Utc::now();
    let date_key = Local::now().format("%Y-%m-%d").to_string();

    log_line(&format!(
        "HTTP {} {} {} | Host={} | UA=\"{}\" | Len={}",
        client_ip,
        req.method(),
        req.uri(),
        host,
        ua,
        len
    ));

    let log_key = format!("logs:{}:{}", date_key, client_ip);
    let accept_language = req
        .headers()
        .get("accept-language")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("-");

    let _: () = redis_conn
        .rpush(
            &log_key,
            json!({
                "timestamp": timestamp.to_rfc3339(),
                "method": req.method().as_str(),
                "uri": req.uri().to_string(),
                "host": host,
                "user_agent": ua,
                "content_length": len,

                "client_ip": client_ip,
                "accept_language": accept_language,
                "remote_addr": remote_addr.ip().to_string()
            })
            .to_string(),
        )
        .await
        .unwrap();
    let _: () = redis_conn.expire(&log_key, 31 * 24 * 60 * 60).await.unwrap();

    
    let method_stat = format!("stats:{}:method:{}:{}", date_key, req.method(), client_ip);
    let host_stat = format!("stats:{}:host:{}:{}", date_key, host, client_ip);

    let _: () = redis_conn.incr(&method_stat, 1).await.unwrap();
    let _: () = redis_conn.incr(&host_stat, 1).await.unwrap();
    let _: () = redis_conn.expire(&method_stat, 31 * 24 * 60 * 60).await.unwrap();
    let _: () = redis_conn.expire(&host_stat, 31 * 24 * 60 * 60).await.unwrap();

    if req.method() == Method::CONNECT {
        return handle_connect(req, client_ip).await;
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
        new_req = new_req.header(k, v);
    }
    let new_req = new_req.body(req.into_body()).unwrap();

    match client.request(new_req).await {
        Ok(resp) => Ok(resp),
        Err(e) => {
            log_line(&format!("HTTP error: {}", e));
            Ok(Response::builder()
                .status(502)
                .body(Body::from("Bad Gateway"))
                .unwrap())
        }
    }
}

async fn handle_connect(
    req: Request<Body>,
    client_ip: String,
) -> Result<Response<Body>, Infallible> {
    let authority = req.uri().authority().unwrap().to_string();
    let start = std::time::Instant::now();
    log_line(&format!("HTTPS CONNECT {} from {}", authority, client_ip));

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
