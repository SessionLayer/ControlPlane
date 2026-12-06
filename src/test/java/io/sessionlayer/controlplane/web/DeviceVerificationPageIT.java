package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.device.DeviceFlowService;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.reactive.server.EntityExchangeResult;

/**
 * The browser leg of the device flow over HTTP: code entry, IdP sign-in,
 * confirmation, and the decision. The SSH client and the browser are both
 * 127.0.0.1 unless a test says otherwise.
 */
class DeviceVerificationPageIT extends AbstractClientAddressIT {

	private static final String SSH_IP = "127.0.0.1";

	@Autowired
	DeviceFlowService deviceFlowService;

	@Test
	void theVerificationPageIsACodeFormThatStartsNothing() {
		long signInsBefore = signIns();

		EntityExchangeResult<String> page = http.get().uri("/v1/auth/verify").exchange().expectStatus().isOk()
				.expectBody(String.class).returnResult();

		assertThat(page.getResponseBody()).contains("<form method=\"post\" action=\"/v1/auth/verify\"")
				.contains("name=\"user_code\"");
		String csp = page.getResponseHeaders().getFirst("Content-Security-Policy");
		assertThat(csp).contains("default-src 'none'").contains("frame-ancestors 'none'")
				.contains("form-action 'self' " + IDP.issuer());
		assertThat(page.getResponseHeaders().getCacheControl()).contains("no-store");
		assertThat(signIns()).isEqualTo(signInsBefore);
	}

	/**
	 * The {@code verification_uri_complete} link a victim could be sent: it fills
	 * in the code and stops there. No sign-in begins, let alone an approval.
	 */
	@Test
	void aUserCodeLinkOnlyFillsInTheForm() {
		DeviceFlowService.Begun begun = deviceFlowService.begin(SSH_IP, null).block();
		String typed = begun.userCode().replace("-", "").toLowerCase(Locale.ROOT);

		http.get().uri("/v1/auth/verify?user_code={code}", typed).exchange().expectStatus().isOk().expectHeader()
				.doesNotExist("Location").expectBody(String.class)
				.value(body -> assertThat(body).contains("value=\"" + begun.userCode() + "\"")
						.contains("Check that this is the code your own terminal shows"));

		assertThat(signInsFor(begun)).isZero();
		assertThat(status(begun)).isEqualTo("pending");
	}

	@Test
	void codeEntrySignInAndApproveAuthorizesTheFlow() {
		DeviceFlowService.Begun begun = deviceFlowService.begin(SSH_IP, null).block();

		SignIn signIn = enterCode(begun.userCode(), null);
		assertThat(signIn.authorize().toString()).startsWith(IDP.issuer() + "/authorize");

		String page = confirmationPage(signIn, "dana@corp.example", null);
		assertThat(page).contains("Approve SSH login from " + SSH_IP + " with code " + begun.userCode() + "?")
				.contains("dana@corp.example").contains("value=\"approve\"").contains("value=\"deny\"")
				.doesNotContain("does not come from this browser's network");
		assertThat(status(begun)).as("the IdP callback alone approves nothing").isEqualTo("pending");

		confirm(page, "approve", signIn.binding(), null).expectStatus().isOk().expectHeader()
				.valueMatches("Set-Cookie", "sl_device_verify=;.*Max-Age=0.*").expectBody(String.class)
				.value(body -> assertThat(body).contains("Approved"));

		DeviceFlowService.Status polled = deviceFlowService.poll(begun.deviceCode()).block();
		assertThat(polled.status()).isEqualTo("authorized");
		assertThat(polled.identity()).isEqualTo("dana@corp.example");
	}

	@Test
	void denyDeniesTheFlow() {
		DeviceFlowService.Begun begun = deviceFlowService.begin(SSH_IP, null).block();
		SignIn signIn = enterCode(begun.userCode(), null);
		String page = confirmationPage(signIn, "eve@corp.example", null);

		confirm(page, "deny", signIn.binding(), null).expectStatus().isOk().expectBody(String.class)
				.value(body -> assertThat(body).contains("Denied"));

		assertThat(deviceFlowService.poll(begun.deviceCode()).block().status()).isEqualTo("denied");
		assertThat(db
				.sql("SELECT detail->>'decision' FROM runtime.audit_event WHERE action = 'device.approve'"
						+ " AND detail->>'device_flow_id' = :id")
				.bind("id", begun.deviceFlowId().toString()).map(row -> row.get(0, String.class)).one().block())
				.isEqualTo("deny");
	}

	/**
	 * The confirmation POST is honoured only with the single-use token from the
	 * page (CSRF) and only from the browser that entered the code.
	 */
	@Test
	void theDecisionNeedsThePagesTokenAndTheBrowserThatEnteredTheCode() {
		DeviceFlowService.Begun begun = deviceFlowService.begin(SSH_IP, null).block();
		SignIn signIn = enterCode(begun.userCode(), null);
		String page = confirmationPage(signIn, "frank@corp.example", null);
		String login = formValue(page, "login");
		String token = formValue(page, "confirm_token");

		confirm(login, "forged-" + token, "approve", signIn.binding(), null).expectStatus().isForbidden();
		confirm(login, "", "approve", signIn.binding(), null).expectStatus().isForbidden();
		confirm(login, token, "approve", null, null).expectStatus().isForbidden();
		confirm(login, token, "approve", "another-browser." + begun.userCode(), null).expectStatus().isForbidden();
		assertThat(status(begun)).isEqualTo("pending");

		confirm(login, token, "approve", signIn.binding(), null).expectStatus().isOk();
		confirm(login, token, "deny", signIn.binding(), null).expectStatus().isForbidden();
		assertThat(status(begun)).isEqualTo("authorized");
	}

	@Test
	void crossSiteSubmissionsAreRefused() {
		DeviceFlowService.Begun begun = deviceFlowService.begin(SSH_IP, null).block();

		submitCode(begun.userCode(), null, "https://attacker.example").expectStatus().isForbidden();
		http.post().uri("/v1/auth/verify").header("Sec-Fetch-Site", "cross-site")
				.contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
				.bodyValue("user_code=" + begun.userCode()).exchange().expectStatus().isForbidden();
		assertThat(signInsFor(begun)).isZero();

		submitCode(begun.userCode(), null, "http://cp.example").expectStatus().isEqualTo(HttpStatus.SEE_OTHER);
	}

	@Test
	void aCrossSiteConfirmationIsRefusedEvenWithTheToken() {
		DeviceFlowService.Begun begun = deviceFlowService.begin(SSH_IP, null).block();
		SignIn signIn = enterCode(begun.userCode(), null);
		String page = confirmationPage(signIn, "gina@corp.example", null);

		http.post().uri("/v1/auth/verify/confirm").header("Origin", "https://attacker.example")
				.header("Cookie", "sl_device_verify=" + signIn.binding())
				.contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
				.bodyValue("login=" + formValue(page, "login") + "&confirm_token=" + formValue(page, "confirm_token")
						+ "&decision=approve")
				.exchange().expectStatus().isForbidden();

		assertThat(status(begun)).isEqualTo("pending");
	}

	/**
	 * A callback URL replayed in another browser - stolen, or sent to a victim - is
	 * refused before the code is even exchanged.
	 */
	@Test
	void theCallbackIsHonouredOnlyInTheBrowserThatEnteredTheCode() {
		DeviceFlowService.Begun begun = deviceFlowService.begin(SSH_IP, null).block();
		SignIn signIn = enterCode(begun.userCode(), null);

		callback(signIn, "hal@corp.example", null, false).expectStatus().isBadRequest().expectBody(String.class)
				.value(body -> assertThat(body).contains("started in a different browser"));

		assertThat(status(begun)).isEqualTo("pending");
		assertThat(db.sql("SELECT status FROM runtime.oidc_login WHERE device_flow_id = :id")
				.bind("id", begun.deviceFlowId()).map(row -> row.get(0, String.class)).one().block())
				.isEqualTo("failed");
	}

	@Test
	void anUnknownOrMalformedCodeIsRefusedWithTheFormAgain() {
		submitCode("ZZZZ-ZZZZ", null, null).expectStatus().isBadRequest().expectBody(String.class)
				.value(body -> assertThat(body).contains("invalid or has expired").contains("name=\"user_code\""));
		submitCode("<script>", null, null).expectStatus().isBadRequest().expectBody(String.class)
				.value(body -> assertThat(body).contains("not a code").doesNotContain("<script>"));
	}

	/**
	 * On a shared NAT the source address is the user's own; the target is what
	 * tells their login from someone else's. It is escaped, and a value that could
	 * disguise itself is not shown at all.
	 */
	@Test
	void theConfirmationNamesTheSshTarget() {
		DeviceFlowService.Begun named = deviceFlowService.begin(SSH_IP, null, "deploy", "web-01").block();
		assertThat(confirmationPage(enterCode(named.userCode(), null), "kim@corp.example", null))
				.contains("<dt>Target</dt><dd>log in as deploy on web-01</dd>");

		DeviceFlowService.Begun markup = deviceFlowService.begin(SSH_IP, null, "<b>root</b>", "db").block();
		assertThat(confirmationPage(enterCode(markup.userCode(), null), "kim@corp.example", null))
				.contains("log in as &lt;b&gt;root&lt;/b&gt; on db").doesNotContain("<b>root</b>");

		DeviceFlowService.Begun disguised = deviceFlowService.begin(SSH_IP, null, "deploy", "web\u202e10-bew").block();
		assertThat(confirmationPage(enterCode(disguised.userCode(), null), "kim@corp.example", null))
				.contains("log in as deploy (node not reported)").doesNotContain("\u202e");

		DeviceFlowService.Begun unknown = deviceFlowService.begin(SSH_IP, null).block();
		assertThat(confirmationPage(enterCode(unknown.userCode(), null), "kim@corp.example", null))
				.contains("<dt>Target</dt><dd>not reported by the Gateway</dd>");
	}

	@Test
	void theConfirmationWarnsWhenTheSshClientIsOnAnotherNetwork() {
		DeviceFlowService.Begun begun = deviceFlowService.begin("203.0.113.50", null).block();
		SignIn signIn = enterCode(begun.userCode(), null);

		assertThat(confirmationPage(signIn, "ivy@corp.example", null)).contains("203.0.113.50")
				.contains("does not come from this browser's network");
	}

	private long signIns() {
		return db.sql("SELECT count(*) FROM runtime.oidc_login").map(row -> row.get(0, Long.class)).one().block();
	}

	private long signInsFor(DeviceFlowService.Begun begun) {
		return db.sql("SELECT count(*) FROM runtime.oidc_login WHERE device_flow_id = :id")
				.bind("id", begun.deviceFlowId()).map(row -> row.get(0, Long.class)).one().block();
	}

	private String status(DeviceFlowService.Begun begun) {
		return db.sql("SELECT status FROM runtime.device_flow WHERE id = :id").bind("id", begun.deviceFlowId())
				.map(row -> row.get(0, String.class)).one().block();
	}
}
