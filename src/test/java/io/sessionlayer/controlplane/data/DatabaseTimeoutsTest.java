package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;

import io.r2dbc.spi.R2dbcBadGrammarException;
import io.r2dbc.spi.R2dbcNonTransientResourceException;
import io.r2dbc.spi.R2dbcTimeoutException;
import org.junit.jupiter.api.Test;
import org.springframework.dao.PessimisticLockingFailureException;
import org.springframework.dao.QueryTimeoutException;

class DatabaseTimeoutsTest {

	@Test
	void aStatementOrLockTimeoutIsRecognisedThroughTheTranslation() {
		// How Spring hands them over: its own exception, the driver's as the cause.
		assertThat(DatabaseTimeouts.isTimeout(new QueryTimeoutException("statement",
				new R2dbcTimeoutException("canceling statement due to statement timeout", "57014")))).isTrue();
		assertThat(DatabaseTimeouts.isTimeout(new PessimisticLockingFailureException("lock",
				new R2dbcNonTransientResourceException("canceling statement due to lock timeout", "55P03")))).isTrue();
		assertThat(DatabaseTimeouts.isTimeout(new R2dbcTimeoutException("bare", "57014"))).isTrue();
		assertThat(DatabaseTimeouts.isTimeout(new IllegalStateException("outer",
				new RuntimeException("middle", new R2dbcTimeoutException("x", "55P03"))))).isTrue();
	}

	@Test
	void anythingElseIsNot() {
		assertThat(DatabaseTimeouts.isTimeout(null)).isFalse();
		assertThat(DatabaseTimeouts.isTimeout(new IllegalStateException("no database involved"))).isFalse();
		assertThat(DatabaseTimeouts.isTimeout(new R2dbcBadGrammarException("syntax", "42601"))).isFalse();
		assertThat(DatabaseTimeouts.isTimeout(new R2dbcTimeoutException("no state"))).isFalse();
		assertThat(DatabaseTimeouts.isTimeout(new java.util.concurrent.TimeoutException("reactor"))).isFalse();
	}
}
