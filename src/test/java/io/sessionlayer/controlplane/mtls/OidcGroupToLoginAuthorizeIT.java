package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.grpc.ManagedChannel;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.groups.GroupSnapshotService;
import io.sessionlayer.controlplane.groups.GroupSnapshotSource;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.DecisionContext;
import io.sessionlayer.controlplane.oidc.GroupsClaim;
import io.sessionlayer.controlplane.oidc.IdTokenValidator;
import io.sessionlayer.controlplane.oidc.IdpJwtDecoder;
import io.sessionlayer.controlplane.oidc.OidcProperties;
import io.sessionlayer.controlplane.oidc.ResolvedIdentity;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jwt.Jwt;
import reactor.core.publisher.Mono;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class OidcGroupToLoginAuthorizeIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;
	@Autowired
	private GroupSnapshotService snapshots;

	@Test
	void oidcValidatedGroupsMapToTheRbacLoginServerSide() {
		String group = "team-" + unique();
		String login = "appuser";
		String email = "grp-" + unique() + "@example.com";

		ResolvedIdentity resolved = resolveFromIdToken(email, group);
		assertThat(resolved.identity()).isEqualTo(email);
		assertThat(resolved.groups()).containsExactly(group);

		UUID nodeId = seedProdNode();
		Node node = nodes.findById(nodeId).block();
		seedGroupAllow(group, List.of(login));
		EnrolledGateway gateway = enroll("gw-oidc-grp-" + unique());

		// Before the CP has captured the groups, the group rule cannot match - and
		// the Gateway asserting them changes nothing.
		AuthorizeResponse deny = authorize(gateway, resolved.identity(), resolved.groups(), node.name(), login);
		assertThat(deny.getDecision()).isEqualTo(Decision.DECISION_DENY);
		assertThat(deny.getSessionToken()).isEmpty();

		snapshots.capture(resolved.identity(), GroupsClaim.asserted(resolved.groups()), Instant.now(),
				GroupSnapshotSource.WEB_LOGIN, resolved.subject()).block();

		AuthorizeResponse allow = authorize(gateway, resolved.identity(), List.of(), node.name(), login);
		assertThat(allow.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		DecisionContext parsed = parse(allow);
		assertThat(parsed.getAllowedLoginsList()).containsExactly(login);
		assertThat(parsed.getPrincipal()).isEqualTo(login);
		assertThat(parsed.getIdentityGroupsList()).containsExactly(group);
	}

	private ResolvedIdentity resolveFromIdToken(String email, String group) {
		IdpJwtDecoder decoder = mock(IdpJwtDecoder.class);
		OidcProperties props = new OidcProperties();
		props.setIdentityClaim("email");
		props.setGroupsClaim("groups");
		Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "sub-" + unique()).claim("email", email)
				.claim("email_verified", true).claim("groups", List.of(group)).claim("nonce", "n-1")
				.issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build();
		when(decoder.decode("t")).thenReturn(Mono.just(jwt));
		return new IdTokenValidator(decoder, props).validate("t", "n-1").block();
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, String identity, List<String> groups, String nodeName,
			String principal) {
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity).addAllIdentityGroups(groups)
				.setNodeName(nodeName).setRequestedPrincipal(principal).setSourceIp("10.0.0.5")
				.setSessionId(UUID.randomUUID().toString()).build();
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return AuthorizationGrpc.newBlockingStub(channel).authorize(request);
		} finally {
			shutdown(channel);
		}
	}

	private static DecisionContext parse(AuthorizeResponse response) {
		try {
			return DecisionContext.parseFrom(response.getSignedContext());
		} catch (Exception e) {
			throw new AssertionError("signed context did not parse", e);
		}
	}

	private UUID seedProdNode() {
		ObjectNode labels = JSON.objectNode().put("env", "prod");
		return nodes.save(Node.create("node-" + unique(), null, labels, "agent", "active", null)).map(Node::id).block();
	}

	private void seedGroupAllow(String group, List<String> principals) {
		ObjectNode identitySelector = JSON.objectNode();
		identitySelector.set("groups", JSON.arrayNode().add(group));
		ObjectNode labelSelector = JSON.objectNode();
		labelSelector.set("env", JSON.objectNode().put("op", "eq").put("value", "prod"));
		dpRules.save(DpRule.create("grp-rule-" + unique(), identitySelector, labelSelector, null, principals, 3600,
				List.of("shell"), "allow", "api")).block();
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
