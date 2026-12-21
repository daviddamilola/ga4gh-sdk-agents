# Security

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting for this
repository (Security tab, "Report a vulnerability"). Include the affected package and
version, and a way to reproduce.

## Supported versions

The packages are pre-1.0. Only the latest release of each receives fixes.

## Deployment assumptions (ga4gh-aai)

- Python 3.10 or newer; `httpx` and `PyJWT[crypto]` kept up to date.
- The host's clock is accurate. Token times are checked with 60 seconds of leeway.
- TLS verification uses the default `httpx` trust store. Supply your own `httpx.Client`
  through `HttpxTransport` to change certificates or proxies.
- Trust configuration (`TrustPolicy`) comes from the operator, not from request data.
- Client secrets and tokens are held in process memory. Persisting them is the
  application's decision through the `TokenStore` port.
- Browser code must not hold client secrets and does not replace server-side validation.
