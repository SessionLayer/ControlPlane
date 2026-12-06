package io.sessionlayer.controlplane.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * The server-rendered pages of the browser sign-in. No script, no external
 * resource, one stylesheet allowed by hash; every value written into a page is
 * HTML-escaped.
 *
 * <p>
 * Each page denies framing ({@code frame-ancestors 'none'}): the confirmation
 * page's Approve button is exactly what a clickjacking page would overlay.
 * Forms may post only to this origin and, where a form leads to the sign-in, to
 * the IdP's authorization endpoint the submission redirects to. Responses are
 * never cached, since the confirmation page carries a single-use token. The
 * referrer policy is {@code same-origin} rather than {@code no-referrer}
 * because the latter turns a same-origin form POST's {@code Origin} into
 * {@code null}, which the POST handlers refuse.
 */
final class AuthPages {

	private static final String STYLE = "body{font-family:sans-serif;max-width:32rem;margin:4rem auto;"
			+ "padding:0 1rem;line-height:1.4}dt{font-weight:bold}dd{margin:0 0 .5rem}"
			+ "code{font-size:1.25rem;letter-spacing:.1em}input{font-size:1.25rem;letter-spacing:.1em}"
			+ "button{font-size:1rem;margin-right:.5rem}.warn,.error{color:#a00}";

	private static final String STYLE_SOURCE = "'sha256-" + sha256Base64(STYLE) + "'";

	private AuthPages() {
	}

	/**
	 * @param formTargetOrigin
	 *            an origin besides this one that a form on the page may submit to
	 *            (through a redirect), or {@code null}
	 */
	static ResponseEntity<String> page(int status, String title, String bodyHtml, String formTargetOrigin) {
		String formAction = "'self'"
				+ (formTargetOrigin == null || formTargetOrigin.isBlank() ? "" : " " + formTargetOrigin);
		String html = "<!doctype html><html><head><meta charset=\"utf-8\">"
				+ "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" + escape(title)
				+ "</title><style>" + STYLE + "</style></head><body><h1>" + escape(title) + "</h1>" + bodyHtml
				+ "</body></html>";
		return ResponseEntity.status(status).contentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8))
				.cacheControl(CacheControl.noStore())
				.header("Content-Security-Policy",
						"default-src 'none'; style-src " + STYLE_SOURCE + "; form-action " + formAction
								+ "; frame-ancestors 'none'; base-uri 'none'")
				.header("Referrer-Policy", "same-origin").body(html);
	}

	static ResponseEntity<String> message(int status, String title, String text) {
		return page(status, title, paragraph(text), null);
	}

	static String paragraph(String text) {
		return "<p>" + escape(text) + "</p>";
	}

	static String escape(String s) {
		if (s == null) {
			return "";
		}
		return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'",
				"&#39;");
	}

	private static String sha256Base64(String value) {
		try {
			return Base64.getEncoder().encodeToString(
					MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 unavailable", e);
		}
	}
}
