//! The fixed `failure_reason` vocabulary.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    DownstreamPermanent4xx,
    Downstream409,
    DownstreamRedirect3xx,
    DownstreamRequestBuildError,
    UnknownVersion,
    UnknownRoute,
    MalformedEnvelope,
    EnvelopePolicyViolation,
    InvalidEnvelopeMac,
    DownstreamTransient4xx,
    Downstream5xx,
    DownstreamNetworkError,
    DownstreamTimeout,
    ShutdownDrain,
    LeaseBudgetInsufficient,
    AuthStopAbandoned,
    QueueAuthFailed,
    QueueRateLimited,
    QueueServerError,
    QueueUnexpected4xx,
    QueueTransportError,
    QueueInvalidResponse,
    QueueAppError,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::DownstreamPermanent4xx => "downstream_permanent_4xx",
            Reason::Downstream409 => "downstream_409",
            Reason::DownstreamRedirect3xx => "downstream_redirect_3xx",
            Reason::DownstreamRequestBuildError => "downstream_request_build_error",
            Reason::UnknownVersion => "unknown_version",
            Reason::UnknownRoute => "unknown_route",
            Reason::MalformedEnvelope => "malformed_envelope",
            Reason::EnvelopePolicyViolation => "envelope_policy_violation",
            Reason::InvalidEnvelopeMac => "invalid_envelope_mac",
            Reason::DownstreamTransient4xx => "downstream_transient_4xx",
            Reason::Downstream5xx => "downstream_5xx",
            Reason::DownstreamNetworkError => "downstream_network_error",
            Reason::DownstreamTimeout => "downstream_timeout",
            Reason::ShutdownDrain => "shutdown_drain",
            Reason::LeaseBudgetInsufficient => "lease_budget_insufficient",
            Reason::AuthStopAbandoned => "auth_stop_abandoned",
            Reason::QueueAuthFailed => "queue_auth_failed",
            Reason::QueueRateLimited => "queue_rate_limited",
            Reason::QueueServerError => "queue_server_error",
            Reason::QueueUnexpected4xx => "queue_unexpected_4xx",
            Reason::QueueTransportError => "queue_transport_error",
            Reason::QueueInvalidResponse => "queue_invalid_response",
            Reason::QueueAppError => "queue_app_error",
        }
    }

    /// Whether the reason was produced by envelope validation (A1-A7).
    pub fn is_poison(self) -> bool {
        matches!(
            self,
            Reason::MalformedEnvelope
                | Reason::UnknownVersion
                | Reason::EnvelopePolicyViolation
                | Reason::InvalidEnvelopeMac
                | Reason::UnknownRoute
        )
    }
}
