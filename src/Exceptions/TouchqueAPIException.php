<?php

namespace Touchque\DeviceRisk\Exceptions;

/** The API returned an error response (status >= 300). `getCode()` is the
 * HTTP status; `getData()` is the decoded JSON body. */
class TouchqueAPIException extends TouchqueException
{
    private ?string $requestId = null;

    /** HTTP status code (e.g. 400, 409, 429). Alias for `getCode()`. */
    public function getStatus(): int
    {
        return $this->getCode();
    }

    /** Machine-readable error code (e.g. "device_risk_off", "card_number_not_allowed"). */
    public function getErrorCode(): ?string
    {
        return $this->getData()['code'] ?? null;
    }

    /** Seconds to wait before retrying (429). */
    public function getRetryAfter(): ?int
    {
        return $this->getData()['retryAfter'] ?? null;
    }

    /**
     * The code to show the user ("Tell support: 7K2-P9Q-XMB"): a refusal's "Why?" case
     * code (`K7P-2QX`), or a 5xx answer's error code (9 characters, XXX-XXX-XXX); your team
     * opens it in the dashboard. Null when the answer has none.
     */
    public function getCaseCode(): ?string
    {
        $code = $this->getData()['caseCode'] ?? null;
        return is_string($code) ? $code : null;
    }

    /**
     * The call's `X-Request-Id` (Touchque's answer header, else a 5xx body's, else the one
     * sent): log it; your team can search it in the dashboard.
     */
    public function getRequestId(): ?string
    {
        return $this->requestId;
    }

    /** @internal Sets the call's X-Request-Id; returns this exception. */
    public function withRequestId(?string $requestId): self
    {
        $this->requestId = $requestId;
        return $this;
    }
}
