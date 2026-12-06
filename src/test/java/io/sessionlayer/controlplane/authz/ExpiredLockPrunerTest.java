package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import reactor.core.publisher.Mono;

/**
 * The expired-lock prune and the retention rule it shares with the lock-feed
 * snapshot.
 */
class ExpiredLockPrunerTest {

	private final AccessLockRepository locks = mock(AccessLockRepository.class);
	private final LockFeedProperties properties = new LockFeedProperties();

	@Test
	void prunesOnlyLocksThatExpiredBeforeTheRetentionWindow() {
		properties.setExpiredRetention(Duration.ofMinutes(2));
		when(locks.deleteExpiredBefore(any())).thenReturn(Mono.just(3));
		Instant before = Instant.now();

		new ExpiredLockPruner(locks, properties).prune();

		ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);
		verify(locks).deleteExpiredBefore(cutoff.capture());
		assertThat(cutoff.getValue()).isBetween(before.minus(Duration.ofMinutes(2)),
				Instant.now().minus(Duration.ofMinutes(2)));
	}

	@Test
	void aFailedPruneIsLoggedNotThrownOntoTheSchedulingPool() {
		when(locks.deleteExpiredBefore(any())).thenReturn(Mono.error(new IllegalStateException("db down")));

		assertThatCode(() -> new ExpiredLockPruner(locks, properties).prune()).doesNotThrowAnyException();
	}

	@Test
	void theDefaultsRetainExpiredLocksForMoreThanTwoResyncs() {
		assertThat(properties.getResyncInterval()).isEqualTo(Duration.ofSeconds(10));
		assertThat(properties.getExpiredRetention()).isEqualTo(Duration.ofSeconds(60));
		assertThat(validator().validate(properties)).isEmpty();
	}

	@Test
	void aRetentionShorterThanTwoResyncsIsRejected() {
		properties.setResyncInterval(Duration.ofSeconds(10));
		properties.setExpiredRetention(Duration.ofSeconds(15));

		assertThat(validator().validate(properties)).singleElement()
				.satisfies(violation -> assertThat(violation.getMessage()).contains("expired-retention"));
	}

	@Test
	void aNonPositiveResyncIntervalIsRejected() {
		properties.setResyncInterval(Duration.ZERO);

		assertThat(validator().validate(properties)).hasSize(1);
	}

	private static Validator validator() {
		return Validation.buildDefaultValidatorFactory().getValidator();
	}
}
