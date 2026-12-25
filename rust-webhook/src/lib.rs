use axum::{extract::State, http::{HeaderMap, StatusCode}, routing::{get, post}, Json, Router};
use chrono::{Days, NaiveDate};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Clone)]
pub struct App {
    pub bot_token: String,
    pub webhook_secret: String,
    pub http: reqwest::Client,
}

/// Remind one day early, never in the past. `None` once the due date has passed.
pub fn remind_on(due: NaiveDate, today: NaiveDate) -> Option<NaiveDate> {
    (due >= today).then(|| due.checked_sub_days(Days::new(1)).map_or(today, |d| d.max(today)))
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/api/v1/health", get(|| async { Json(json!({"status": "ok"})) }))
        .route("/api/v1/languages", get(|| async { Json(json!(["hi", "en"])) }))
        .route("/api/v1/demo/explain", post(explain))
        .route("/telegram/webhook", post(webhook))
        .with_state(app)
}

#[derive(Deserialize)]
struct Demo { document: String, language: String }

async fn explain(Json(q): Json<Demo>) -> (StatusCode, Json<Value>) {
    let text = match (q.document.as_str(), q.language.as_str()) {
        ("electricity_bill", "hi") => "Yeh bijli ka bill hai. 28 December tak ₹1,240 bharna hai.",
        ("electricity_bill", "en") => "This is an electricity bill. Pay ₹1,240 by 28 December.",
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"code": "unsupported", "message": "Unsupported document or language"}}))),
    };
    (StatusCode::OK, Json(json!({"text": text, "audio_url": null})))
}

/// Text to send back for an incoming Telegram message.
pub fn reply_for(msg: &Value) -> &'static str {
    if msg.get("photo").is_some() {
        "Photo mil gaya. Padhne wala hissa abhi ban raha hai."
    } else {
        "Bill, letter ya notice ki photo bhejo. OTP, PIN ya bank password kabhi share mat karna."
    }
}

async fn webhook(State(app): State<App>, headers: HeaderMap, Json(update): Json<Value>) -> StatusCode {
    let secret = headers.get("x-telegram-bot-api-secret-token").and_then(|v| v.to_str().ok());
    if secret != Some(app.webhook_secret.as_str()) {
        return StatusCode::UNAUTHORIZED;
    }
    if let Some(chat) = update["message"]["chat"]["id"].as_i64() {
        let text = reply_for(&update["message"]);
        // Answer Telegram at once; send the reply in the background.
        tokio::spawn(async move {
            let url = format!("https://api.telegram.org/bot{}/sendMessage", app.bot_token);
            let sent = app.http.post(url).json(&json!({"chat_id": chat, "text": text})).send().await;
            if sent.and_then(|r| r.error_for_status()).is_err() {
                // The error holds the token in its URL, so it is not printed.
                eprintln!("telegram send failed");
            }
        });
    }
    StatusCode::OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    fn day(d: u32) -> NaiveDate { NaiveDate::from_ymd_opt(2026, 12, d).unwrap() }

    #[test]
    fn reminder_dates() {
        assert_eq!(remind_on(day(28), day(24)), Some(day(27)));
        assert_eq!(remind_on(day(24), day(24)), Some(day(24)));
        assert_eq!(remind_on(day(20), day(24)), None);
    }

    #[tokio::test]
    async fn demo_endpoint() {
        let app = App { bot_token: "t".into(), webhook_secret: "s".into(), http: reqwest::Client::new() };
        let req = Request::post("/api/v1/demo/explain")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"document":"electricity_bill","language":"en"}"#))
            .unwrap();
        assert_eq!(router(app).oneshot(req).await.unwrap().status(), StatusCode::OK);
    }
}
