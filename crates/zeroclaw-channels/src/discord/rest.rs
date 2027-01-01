//! Outbound Discord REST: turn a message (content + future embeds/components,
//! via [`DiscordOutgoing`]) plus optional files into an HTTP request and parse
//! the response. Channel-message + reaction-URL builders only — interaction
//! callbacks (defer/reject/followup) live in `interaction`.

use std::fmt::Write as _;
use std::path::PathBuf;

use reqwest::multipart::{Form, Part};

use super::types::DiscordOutgoing;

/// POST a content-only plain-text message and return the new message's ID.
/// A thin adapter over [`send_discord_message_payload`] for the many callers
/// (non-first chunks, streaming replies, approvals) that send no embeds.
pub(crate) async fn send_discord_message_json(
    client: &reqwest::Client,
    bot_token: &str,
    recipient: &str,
    content: &str,
) -> anyhow::Result<String> {
    send_discord_message_payload(
        client,
        bot_token,
        recipient,
        &DiscordOutgoing::text(content),
    )
    .await
}

/// POST a full message envelope (content plus any embeds) and return the new
/// message's ID. Callers that don't need the ID can discard it.
pub(crate) async fn send_discord_message_payload(
    client: &reqwest::Client,
    bot_token: &str,
    recipient: &str,
    payload: &DiscordOutgoing,
) -> anyhow::Result<String> {
    let url = format!("https://discord.com/api/v10/channels/{recipient}/messages");
    let body = payload.to_rest_json();

    let resp = client
        .post(&url)
        .header("Authorization", format!("Bot {bot_token}"))
        .json(&body)
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let err = resp
            .text()
            .await
            .unwrap_or_else(|e| format!("<failed to read response body: {e}>"));
        anyhow::bail!("Discord send message failed ({status}): {err}");
    }

    extract_message_id(resp).await
}

/// POST a full message envelope with file attachments via multipart,
/// returning the new message's ID. Callers that don't need the ID can discard it.
pub(crate) async fn send_discord_message_payload_with_files(
    client: &reqwest::Client,
    bot_token: &str,
    recipient: &str,
    payload: &DiscordOutgoing,
    files: &[PathBuf],
) -> anyhow::Result<String> {
    let url = format!("https://discord.com/api/v10/channels/{recipient}/messages");

    let mut form = Form::new().text("payload_json", payload.payload_json());

    for (idx, path) in files.iter().enumerate() {
        let bytes = tokio::fs::read(path).await.map_err(|error| {
            ::zeroclaw_log::record!(
                ERROR,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({
                        "path": path.display().to_string(),
                        "phase": "attachment_read",
                        "error": format!("{}", error),
                    })),
                "discord: failed to read attachment"
            );
            anyhow::Error::msg(format!(
                "Discord attachment read failed for '{}': {error}",
                path.display()
            ))
        })?;
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        form = form.part(
            format!("files[{idx}]"),
            Part::bytes(bytes).file_name(filename),
        );
    }

    let resp = client
        .post(&url)
        .header("Authorization", format!("Bot {bot_token}"))
        .multipart(form)
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let err = resp
            .text()
            .await
            .unwrap_or_else(|e| format!("<failed to read response body: {e}>"));
        anyhow::bail!("Discord send message with files failed ({status}): {err}");
    }

    extract_message_id(resp).await
}

async fn extract_message_id(resp: reqwest::Response) -> anyhow::Result<String> {
    let body: serde_json::Value = resp.json().await?;
    body.get("id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({"field": "id"})),
                "discord: send response missing id field"
            );
            anyhow::Error::msg("Discord send response missing 'id' field")
        })
}

/// Outcome of a Discord message edit request, surfacing HTTP 429 rate-limit backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscordEditOutcome {
    Updated,
    RateLimited { retry_after_ms: u64 },
}

/// Per-channel monotonic backoff deadline for Discord HTTP 429 rate-limit responses.
#[derive(Debug, Default, Clone)]
pub(crate) struct DiscordRateLimitBackoff {
    deadline: Option<std::time::Instant>,
}

impl DiscordRateLimitBackoff {
    /// Returns `true` when `now` is strictly before the recorded 429 backoff deadline.
    pub(crate) fn is_rate_limited_at(&self, now: std::time::Instant) -> bool {
        self.deadline.is_some_and(|d| now < d)
    }

    /// Advance the backoff deadline to at least `now + retry_after` (never shrinking an existing later deadline).
    pub(crate) fn record_429_at(
        &mut self,
        now: std::time::Instant,
        retry_after: std::time::Duration,
    ) {
        let candidate = now + retry_after;
        self.deadline = Some(match self.deadline {
            Some(existing) if existing > candidate => existing,
            _ => candidate,
        });
    }
}

/// Parse Discord's `Retry-After` or `X-RateLimit-Reset-After` header (in seconds) into milliseconds.
pub(crate) fn parse_discord_retry_after_ms(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers
        .get("Retry-After")
        .or_else(|| headers.get("X-RateLimit-Reset-After"))
        .and_then(|v| v.to_str().ok())?;
    let secs: f64 = raw.trim().parse().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "secs is validated as finite and non-negative above"
    )]
    let ms = (secs * 1_000.0).ceil() as u64;
    Some(ms)
}

/// Edit an existing Discord message with content only, returning [`DiscordEditOutcome`]
/// so callers can advance rate-limit backoff on HTTP 429.
pub(crate) async fn edit_discord_message_with_outcome(
    client: &reqwest::Client,
    bot_token: &str,
    channel_id: &str,
    message_id: &str,
    content: &str,
) -> anyhow::Result<DiscordEditOutcome> {
    edit_discord_message_payload_with_outcome(
        client,
        bot_token,
        channel_id,
        message_id,
        &DiscordOutgoing::text(content),
    )
    .await
}

pub(crate) async fn edit_discord_message_payload(
    client: &reqwest::Client,
    bot_token: &str,
    channel_id: &str,
    message_id: &str,
    payload: &DiscordOutgoing,
) -> anyhow::Result<()> {
    let _ = edit_discord_message_payload_with_outcome(
        client, bot_token, channel_id, message_id, payload,
    )
    .await?;
    Ok(())
}

pub(crate) async fn edit_discord_message_payload_with_outcome(
    client: &reqwest::Client,
    bot_token: &str,
    channel_id: &str,
    message_id: &str,
    payload: &DiscordOutgoing,
) -> anyhow::Result<DiscordEditOutcome> {
    let url = format!("https://discord.com/api/v10/channels/{channel_id}/messages/{message_id}");
    let body = payload.to_rest_json();

    let resp = client
        .patch(&url)
        .header("Authorization", format!("Bot {bot_token}"))
        .json(&body)
        .send()
        .await?;

    if resp.status().as_u16() == 429 {
        let retry_after_ms = parse_discord_retry_after_ms(resp.headers()).unwrap_or(1_000);
        ::zeroclaw_log::record!(
            DEBUG,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                .with_attrs(::serde_json::json!({"retry_after_ms": retry_after_ms})),
            "edit message rate-limited (429), recording backoff"
        );
        return Ok(DiscordEditOutcome::RateLimited { retry_after_ms });
    }

    if !resp.status().is_success() {
        let status = resp.status();
        let err = resp
            .text()
            .await
            .unwrap_or_else(|e| format!("<failed to read response body: {e}>"));
        anyhow::bail!("edit message failed ({status}): {err}");
    }

    Ok(DiscordEditOutcome::Updated)
}

/// Delete a Discord message.
/// Returns `Ok(())` on success. On HTTP 429 (rate limited), logs at debug
/// level and returns `Ok(())` since a stale message is cosmetic only.
pub(crate) async fn delete_discord_message(
    client: &reqwest::Client,
    bot_token: &str,
    channel_id: &str,
    message_id: &str,
) -> anyhow::Result<()> {
    let url = format!("https://discord.com/api/v10/channels/{channel_id}/messages/{message_id}");

    let resp = client
        .delete(&url)
        .header("Authorization", format!("Bot {bot_token}"))
        .send()
        .await?;

    if resp.status().as_u16() == 429 {
        ::zeroclaw_log::record!(
            DEBUG,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note),
            "delete message rate-limited (429), skipping"
        );
        return Ok(());
    }

    if !resp.status().is_success() {
        let status = resp.status();
        let err = resp
            .text()
            .await
            .unwrap_or_else(|e| format!("<failed to read response body: {e}>"));
        anyhow::bail!("delete message failed ({status}): {err}");
    }

    Ok(())
}

pub(crate) fn encode_emoji_for_discord(emoji: &str) -> String {
    let trimmed = emoji.trim();
    let unwrapped = trimmed
        .strip_prefix("<a:")
        .or_else(|| trimmed.strip_prefix("<:"))
        .and_then(|s| s.strip_suffix('>'))
        .or_else(|| trimmed.strip_prefix("a:"))
        .filter(|s| s.contains(':'))
        .unwrap_or(trimmed);

    if let Some((name, id)) = unwrapped.split_once(':')
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && is_discord_snowflake(id)
    {
        return format!("{name}:{id}");
    }

    let mut encoded = String::new();
    for byte in trimmed.as_bytes() {
        let _ = write!(encoded, "%{byte:02X}");
    }
    encoded
}

fn is_discord_snowflake(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_digit())
}

/// Builds the reaction endpoint URL. Channel and message ids must be Discord
/// snowflakes (ASCII digits) and the emoji must not be empty or a dot segment,
/// so tool-supplied values cannot escape the `reactions/{emoji}/@me` route.
pub(crate) fn discord_reaction_url(
    channel_id: &str,
    message_id: &str,
    emoji: &str,
) -> anyhow::Result<String> {
    let raw_id = message_id.strip_prefix("discord_").unwrap_or(message_id);
    if !is_discord_snowflake(channel_id) {
        anyhow::bail!("invalid Discord channel id for reaction: {channel_id:?}");
    }
    if !is_discord_snowflake(raw_id) {
        anyhow::bail!("invalid Discord message id for reaction: {message_id:?}");
    }
    if matches!(emoji.trim(), "" | "." | "..") {
        anyhow::bail!("invalid Discord reaction emoji: {emoji:?}");
    }
    let encoded_emoji = encode_emoji_for_discord(emoji);
    Ok(format!(
        "https://discord.com/api/v10/channels/{channel_id}/messages/{raw_id}/reactions/{encoded_emoji}/@me"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};
    use std::time::{Duration, Instant};

    #[test]
    fn parses_discord_retry_after_and_reset_after_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("Retry-After", HeaderValue::from_static("2.5"));
        assert_eq!(parse_discord_retry_after_ms(&headers), Some(2_500));

        let mut reset_only = HeaderMap::new();
        reset_only.insert("X-RateLimit-Reset-After", HeaderValue::from_static("1.25"));
        assert_eq!(parse_discord_retry_after_ms(&reset_only), Some(1_250));

        let mut both = HeaderMap::new();
        both.insert("Retry-After", HeaderValue::from_static("3"));
        both.insert("X-RateLimit-Reset-After", HeaderValue::from_static("1"));
        assert_eq!(parse_discord_retry_after_ms(&both), Some(3_000));

        let empty = HeaderMap::new();
        assert_eq!(parse_discord_retry_after_ms(&empty), None);
    }

    #[test]
    fn rate_limit_backoff_deadline_advances_and_blocks_retries_until_elapsed() {
        let mut backoff = DiscordRateLimitBackoff::default();
        let now = Instant::now();
        assert!(!backoff.is_rate_limited_at(now));

        backoff.record_429_at(now, Duration::from_millis(1_500));
        assert!(backoff.is_rate_limited_at(now + Duration::from_millis(500)));
        assert!(backoff.is_rate_limited_at(now + Duration::from_millis(1_499)));
        assert!(!backoff.is_rate_limited_at(now + Duration::from_millis(1_500)));

        // A shorter 429 must not shrink an already-later deadline.
        backoff.record_429_at(now + Duration::from_millis(100), Duration::from_millis(200));
        assert!(backoff.is_rate_limited_at(now + Duration::from_millis(1_499)));
    }
}
