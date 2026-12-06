package io.sessionlayer.controlplane.configapi;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.data.config.BreakglassPolicy;
import io.sessionlayer.controlplane.data.config.BreakglassPolicyRepository;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.CursorPages;
import java.util.Map;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.relational.core.query.Criteria;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

@Service
public class BreakglassPolicyConfigService {

	private static final String ORIGIN_API = "api";

	private final BreakglassPolicyRepository policies;
	private final CursorPages cursorPages;
	private final AuditEventStore audit;
	private final TransactionalOperator tx;

	public BreakglassPolicyConfigService(BreakglassPolicyRepository policies, CursorPages cursorPages,
			AuditEventStore audit, TransactionalOperator tx) {
		this.policies = policies;
		this.cursorPages = cursorPages;
		this.audit = audit;
		this.tx = tx;
	}

	public Mono<CursorPages.Page<BreakglassPolicy>> list(String cursor, Integer limit) {
		return cursorPages.page(BreakglassPolicy.class, Criteria.empty(), cursor, limit, BreakglassPolicy::id);
	}

	public Mono<BreakglassPolicy> get(UUID id) {
		return policies.findById(id).switchIfEmpty(Mono.error(ApiProblemException.notFound("breakglass policy", id)));
	}

	public Mono<BreakglassPolicy> create(String actor, String name) {
		return persist(BreakglassPolicy.create(name, ORIGIN_API), actor, "breakglass_policy.create", name);
	}

	public Mono<Void> delete(UUID id, String actor) {
		return policies.findById(id).flatMap(before -> deleteWithAudit(id, actor, before))
				.switchIfEmpty(Mono.defer(() -> deleteWithAudit(id, actor, null)));
	}

	private Mono<Void> deleteWithAudit(UUID id, String actor, BreakglassPolicy before) {
		return tx.transactional(policies.deleteById(id)
				.then(audit.recordChange(actor, id.toString(), "breakglass_policy.delete", Map.of(), before, null)));
	}

	private Mono<BreakglassPolicy> persist(BreakglassPolicy policy, String actor, String action, String name) {
		Mono<BreakglassPolicy> body = policies.save(policy)
				.flatMap(saved -> audit
						.recordChange(actor, saved.id().toString(), action, Map.of("name", name), null, saved)
						.thenReturn(saved));
		return tx.transactional(body).onErrorMap(DataIntegrityViolationException.class,
				e -> ApiProblemException.conflict("a breakglass policy named '" + name + "' already exists"));
	}
}
