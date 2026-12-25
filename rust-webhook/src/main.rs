#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let app = kaagaz::App {
        bot_token: std::env::var("TELEGRAM_BOT_TOKEN")?,
        webhook_secret: std::env::var("TELEGRAM_WEBHOOK_SECRET")?,
        http: reqwest::Client::new(),
    };
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, kaagaz::router(app)).await?;
    Ok(())
}
