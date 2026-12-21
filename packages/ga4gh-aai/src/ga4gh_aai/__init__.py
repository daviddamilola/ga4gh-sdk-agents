"""GA4GH AAI SDK: client flows and Passport Clearinghouse validation.

Two roles, kept apart:

* :class:`AAIClient` authenticates a researcher at a Broker and obtains Visas
  (UserInfo) or a Passport (token exchange).
* :class:`Clearinghouse` validates Passports and Visas against an explicit
  :class:`TrustPolicy` and returns evidence for the data holder's own policy.
"""

from . import errors
from ._jwt import decode_unverified
from .clearinghouse import Clearinghouse, access_expiry, require_ttl
from .client import AAIClient
from .http import HttpResponse, HttpTransport, HttpxTransport, UrlPolicy
from .models import (
    IdentityBinding,
    PassportOrigin,
    PassportToken,
    RejectedVisa,
    SecretToken,
    TokenSet,
    UnverifiedJwt,
    UserInfoVisas,
    ValidatedPassport,
    ValidatedVisa,
    VisaFormat,
    VisaObject,
)
from .oidc import AuthorizationRequest
from .profile import AAI_1_0, AAI_1_2, AAIProfile
from .storage import InMemoryTokenStore, TokenStore
from .trust import TrustedBroker, TrustedVisaIssuer, TrustPolicy

__version__ = "0.1.0"

__all__ = [
    "AAI_1_0",
    "AAI_1_2",
    "AAIClient",
    "AAIProfile",
    "AuthorizationRequest",
    "Clearinghouse",
    "HttpResponse",
    "HttpTransport",
    "HttpxTransport",
    "IdentityBinding",
    "InMemoryTokenStore",
    "PassportOrigin",
    "PassportToken",
    "RejectedVisa",
    "SecretToken",
    "TokenSet",
    "TokenStore",
    "TrustPolicy",
    "TrustedBroker",
    "TrustedVisaIssuer",
    "UnverifiedJwt",
    "UrlPolicy",
    "UserInfoVisas",
    "ValidatedPassport",
    "ValidatedVisa",
    "VisaFormat",
    "VisaObject",
    "access_expiry",
    "decode_unverified",
    "errors",
    "require_ttl",
]
