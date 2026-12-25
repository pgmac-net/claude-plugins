"""A urllib handler that refuses redirects, so a credential reaches only the URL that was checked."""

from __future__ import annotations

import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Give it to build_opener. Each caller builds its own opener: they differ on proxies."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: PLR0913, PLR0917  pylint: disable=too-many-arguments,too-many-positional-arguments
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
