package io.sessionlayer.controlplane.support;

import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.transaction.reactive.TransactionalOperator;

@AutoConfigureWebTestClient
public abstract class AbstractConfigApiIT extends AbstractAuthIT {

	@Autowired
	protected WebTestClient client;
	@Autowired
	protected AuditEventRepository auditEvents;
	@Autowired
	private MachineIdentityService machineIdentity;
	@Autowired
	private ServiceAccountRepository serviceAccounts;
	@Autowired
	private PlatformRoleRepository roles;
	@Autowired
	private RoleBindingRepository bindings;
	@Autowired
	private DatabaseClient db;
	@Autowired
	private TransactionalOperator tx;

	/**
	 * Appends a chained audit row with its own occurred_at, for a test that needs
	 * one the store would not stamp (a search window). Verify the shared chain only
	 * from a checkpoint taken after such rows; see {@link AuditChainTestSupport}.
	 */
	protected AuditEvent appendChainedAudit(AuditEvent unchained) {
		return AuditChainTestSupport.appendChained(db, tx, auditEvents, unchained).block();
	}

	protected String tokenWith(String saName, String... permissions) {
		ServiceAccount sa = serviceAccounts.save(ServiceAccount.create(saName, "test", "client_secret", "api")).block();
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		if (permissions.length > 0) {
			PlatformRole role = roles
					.save(PlatformRole.create("role-" + UUID.randomUUID(), List.of(permissions), "test", "default"))
					.block();
			bindings.save(RoleBinding.create(role.id(), "user", Identities.serviceAccount(saName), null, "default"))
					.block();
		}
		var token = machineIdentity.issueToken(new MachineIdentityService.TokenRequest("client_credentials", saName,
				null, null, issued.clientSecret(), null), "203.0.113.30").block();
		return token.accessToken();
	}
}
