# Security testing boundary

This application assesses authorized loopback fixtures. It is not an internet vulnerability scanner. All target hosts, ports and path scopes are explicit; address pinning and redirect refusal reduce scope escape. Configured request and response limits apply to HTTP modules.

The current tests exercise scope rejection, ownership, account access checks, benign probe signals, imports, findings, cancellation, analytics and PDF behavior. See TEST_RESULTS.md for outcomes from this preparation.

SQL error text, a reflected harmless marker and successful cross-account status codes are signals requiring evidence review. Burp/ZAP imports receive selected header redaction, which is not a universal guarantee that arbitrary uploaded evidence contains no personal information. Review reports before sharing. No private Desktop reports or databases are included.
