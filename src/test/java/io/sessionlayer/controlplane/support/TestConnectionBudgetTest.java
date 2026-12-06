package io.sessionlayer.controlplane.support;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.test.context.cache.ContextCache;

class TestConnectionBudgetTest {

	@Test
	void everyCachedContextAndAHandStartedReplicaFitUnderTheConnectionLimit() {
		int applications = ContextCache.DEFAULT_MAX_CONTEXT_CACHE_SIZE + 1;

		assertThat(applications * TestConnectionBudget.POOL_MAX_SIZE)
				.isLessThanOrEqualTo(TestConnectionBudget.MAX_CONNECTIONS - TestConnectionBudget.SUPERUSER_RESERVED);
	}
}
