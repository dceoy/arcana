//! Workers runtime glue: bindings, body streaming, enqueueing, logging and responses.

use std::sync::LazyLock;

use arcana_core::edge_config::{EdgeConfig, PRIMARY_QUEUE_BINDING};
use arcana_core::json::{to_canonical, Object, Value};
use worker::js_sys::{Reflect, Uint8Array};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::web_sys::ReadableStreamDefaultReader;
use worker::{
    console_log, event, Context, Date, Env, Headers, MessageBuilder, QueueContentType, Request,
    Response, Result,
};

use crate::ingress::{
    admit, find_route, Admission, Admitted, Bindings, Head, Rejection, BAD_REQUEST, INTERNAL,
    UNAVAILABLE,
};

/// Parsed once per isolate.
static CONFIG: LazyLock<Option<EdgeConfig>> =
    LazyLock::new(|| EdgeConfig::parse(include_str!(concat!(env!("OUT_DIR"), "/edge.toml"))).ok());

impl Bindings for Env {
    fn has_queue(&self) -> bool {
        self.queue(PRIMARY_QUEUE_BINDING).is_ok()
    }

    fn secret(&self, name: &str) -> Option<String> {
        Some(Env::secret(self, name).ok()?.to_string())
    }
}

enum Outcome {
    Healthy,
    Accepted { delivery_id: String },
    Ambiguous { delivery_id: String },
    Rejected(Rejection),
}

#[event(fetch)]
async fn fetch(request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let started = Date::now().as_millis();
    let mut route_id = None;
    let outcome = handle(&request, &env, &mut route_id)
        .await
        .unwrap_or_else(Outcome::Rejected);
    log(&outcome, route_id, Date::now().as_millis() - started);
    respond(outcome, request.inner().method() == "HEAD")
}

async fn handle(
    request: &Request,
    env: &Env,
    route_id: &mut Option<&'static str>,
) -> std::result::Result<Outcome, Rejection> {
    let url = request.url().map_err(|_| BAD_REQUEST)?;
    let config = CONFIG.as_ref();
    // Looked up first so that a rejection is still attributed to the route it names.
    *route_id = config
        .and_then(|config| find_route(config, url.path()))
        .map(|(id, _)| id);
    let admission = admit(
        config,
        env,
        &Head {
            scheme: url.scheme(),
            path: url.path(),
            query: url.query(),
            method: &request.inner().method(),
            header: &|name| request.headers().get(name).ok().flatten(),
        },
    )?;
    let Admission::Ingress(admitted) = admission else {
        return Ok(Outcome::Healthy);
    };

    let body = read_body(request, &admitted).await?;
    let mut random = [0; 10];
    getrandom::getrandom(&mut random).map_err(|_| INTERNAL)?;
    let sealed = admitted.seal(body, Date::now().as_millis(), random)?;

    let queue = env.queue(PRIMARY_QUEUE_BINDING).map_err(|_| UNAVAILABLE)?;
    // An explicit zero delay keeps a queue-level default from postponing the first delivery.
    let message = MessageBuilder::new(sealed.envelope)
        .content_type(QueueContentType::Text)
        .delay_seconds(0)
        .build();
    let delivery_id = sealed.delivery_id;
    Ok(match queue.send(message).await {
        Ok(()) => Outcome::Accepted { delivery_id },
        Err(_) => Outcome::Ambiguous { delivery_id },
    })
}

/// Reads through the raw reader because `worker::ByteStream` reports an aborted body as complete.
async fn read_body(
    request: &Request,
    admitted: &Admitted<'_>,
) -> std::result::Result<Vec<u8>, Rejection> {
    let mut body = Vec::new();
    let Some(stream) = request.inner().body() else {
        return Ok(body);
    };
    let reader: ReadableStreamDefaultReader = stream.get_reader().unchecked_into();
    loop {
        let step = JsFuture::from(reader.read())
            .await
            .map_err(|_| BAD_REQUEST)?;
        let field = |name: &str| Reflect::get(&step, &JsValue::from_str(name));
        if field("done").map_err(|_| BAD_REQUEST)?.is_truthy() {
            return Ok(body);
        }
        let chunk: Uint8Array = field("value")
            .map_err(|_| BAD_REQUEST)?
            .dyn_into()
            .map_err(|_| BAD_REQUEST)?;
        if let Err(rejection) = admitted.append(&mut body, &chunk.to_vec()) {
            let _ = reader.cancel();
            return Err(rejection);
        }
    }
}

fn log(outcome: &Outcome, route_id: Option<&str>, duration_ms: u64) {
    let nullable = |s: Option<&str>| s.map_or(Value::Null, Value::str);
    let (event, name, delivery_id, error) = match outcome {
        Outcome::Healthy => return,
        Outcome::Accepted { delivery_id } => {
            ("ingress_accepted", "enqueued", Some(delivery_id), None)
        }
        Outcome::Ambiguous { delivery_id } => (
            "ingress_ambiguous",
            "enqueue_ambiguous",
            Some(delivery_id),
            Some((503, "enqueue_failed")),
        ),
        Outcome::Rejected(r) => (
            "ingress_rejected",
            "rejected",
            None,
            Some((r.status, r.code)),
        ),
    };
    let mut fields: Object = vec![
        ("event".into(), Value::str(event)),
        ("outcome".into(), Value::str(name)),
        (
            "delivery_id".into(),
            nullable(delivery_id.map(String::as_str)),
        ),
        ("route_id".into(), nullable(route_id)),
        ("duration_ms".into(), Value::Int(duration_ms.into())),
    ];
    if let Some((status, code)) = error {
        fields.push(("http_status".into(), Value::Int(status.into())));
        fields.push(("error_code".into(), Value::str(code)));
    }
    console_log!("{}", to_canonical(&Value::Object(fields)));
}

fn respond(outcome: Outcome, head: bool) -> Result<Response> {
    let object = |key: &str, value| Value::Object(vec![(key.to_string(), value)]);
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let (status, body) = match outcome {
        Outcome::Healthy => (200, object("status", Value::str("ok"))),
        Outcome::Accepted { delivery_id } => (202, object("delivery_id", Value::Str(delivery_id))),
        Outcome::Ambiguous { .. } => (503, error_body(&UNAVAILABLE)),
        Outcome::Rejected(rejection) => {
            if let Some(allow) = rejection.allow {
                headers.set("allow", allow)?;
            }
            (rejection.status, error_body(&rejection))
        }
    };
    let response = if head {
        Response::empty()?
    } else {
        Response::ok(to_canonical(&body))?
    };
    Ok(response.with_status(status).with_headers(headers))
}

fn error_body(rejection: &Rejection) -> Value {
    Value::Object(vec![(
        "error".into(),
        Value::Object(vec![
            ("code".into(), Value::str(rejection.code)),
            ("message".into(), Value::str(rejection.message)),
        ]),
    )])
}
