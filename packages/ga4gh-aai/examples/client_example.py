"""Command-line client: log in at a Broker, then get a Passport (or Visas).

export AAI_ISSUER=https://broker.example.org/oidc
export AAI_CLIENT_ID=my-client
export AAI_CLIENT_SECRET=...            # omit for a public client
export AAI_REDIRECT_URI=http://localhost:8765/callback   # as registered at the Broker
export AAI_DESTINATION=https://drs.example.org/ga4gh/drs/v1
uv run python packages/ga4gh-aai/examples/client_example.py
"""

from __future__ import annotations

import os

from ga4gh_aai import AAIClient, decode_unverified, errors


def main() -> None:
    client = AAIClient(
        issuer=os.environ["AAI_ISSUER"],
        client_id=os.environ["AAI_CLIENT_ID"],
        client_secret=os.environ.get("AAI_CLIENT_SECRET"),
        redirect_uri=os.environ["AAI_REDIRECT_URI"],
    )

    request = client.begin_authorization()
    print("Open this URL and log in:\n\n ", request.url, "\n")
    callback = input("Paste the full URL you were redirected to: ").strip()
    tokens = client.complete_authorization(request, callback)
    print("Authenticated as", tokens.subject)

    try:
        passport = client.exchange_for_passport([os.environ["AAI_DESTINATION"]])
    except errors.UnsupportedFeatureError as unsupported:
        print("No token exchange:", unsupported)
        visas = client.fetch_visas()
        print(f"UserInfo returned {len(visas.visas)} visa(s) (unverified):")
        for visa in visas.visas:
            claim = decode_unverified(visa).claims.get("ga4gh_visa_v1", {})
            print("  -", claim.get("type"), claim.get("value"))
        return

    print("Got a Passport for", ", ".join(passport.destinations))
    # Attach it to requests for that service only:
    #   httpx.get(url, headers=passport.bearer_for(url))


if __name__ == "__main__":
    main()
