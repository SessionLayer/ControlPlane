package io.sessionlayer.controlplane.grpc;

import static org.assertj.core.api.Assertions.assertThat;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.r2dbc.spi.R2dbcNonTransientResourceException;
import io.r2dbc.spi.R2dbcTimeoutException;
import org.junit.jupiter.api.Test;
import org.springframework.dao.PessimisticLockingFailureException;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.dao.TransientDataAccessResourceException;

class GrpcErrorsDatabaseTimeoutTest {

	@Test
	void aStatementOrLockTimeoutAnswersAsTheDeadlineDoes() {
		StatusRuntimeException statement = GrpcErrors.toStatus(
				new QueryTimeoutException("statement",
						new R2dbcTimeoutException("canceling statement due to statement timeout", "57014")),
				"Authorize");
		StatusRuntimeException lock = GrpcErrors.toStatus(
				new PessimisticLockingFailureException("lock",
						new R2dbcNonTransientResourceException("canceling statement due to lock timeout", "55P03")),
				"Authorize");

		for (StatusRuntimeException status : new StatusRuntimeException[]{statement, lock}) {
			assertThat(status.getStatus().getCode()).isEqualTo(Status.Code.DEADLINE_EXCEEDED);
			// Generic, like every other description: nothing of the SQL error leaves.
			assertThat(status.getStatus().getDescription()).isEqualTo("request deadline exceeded");
		}
	}

	@Test
	void anyOtherDatabaseErrorStaysInternal() {
		StatusRuntimeException status = GrpcErrors.toStatus(new TransientDataAccessResourceException("gone",
				new R2dbcNonTransientResourceException("terminating connection", "57P01")), "Authorize");

		assertThat(status.getStatus().getCode()).isEqualTo(Status.Code.INTERNAL);
	}
}
