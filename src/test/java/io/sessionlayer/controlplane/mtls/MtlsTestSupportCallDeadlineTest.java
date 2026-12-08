package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.Deadline;
import io.grpc.MethodDescriptor;
import io.sessionlayer.controlplane.grpc.v1.LockFeedGrpc;
import io.sessionlayer.controlplane.grpc.v1.PresenceGrpc;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class MtlsTestSupportCallDeadlineTest {

	/** The call options the interceptor hands on. */
	private static final class Capture extends Channel {

		CallOptions options;

		@Override
		public <Q, R> ClientCall<Q, R> newCall(MethodDescriptor<Q, R> method, CallOptions callOptions) {
			options = callOptions;
			return null;
		}

		@Override
		public String authority() {
			return "localhost";
		}
	}

	private static CallOptions intercepted(MethodDescriptor<?, ?> method, CallOptions options) {
		Capture next = new Capture();
		MtlsTestSupport.callDeadlines().interceptCall(method, options, next);
		return next.options;
	}

	@Test
	void aUnaryCallWithoutADeadlineGetsTheTestDeadline() {
		Deadline deadline = intercepted(PresenceGrpc.getHeartbeatMethod(), CallOptions.DEFAULT).getDeadline();

		assertThat(deadline).isNotNull();
		long remaining = deadline.timeRemaining(TimeUnit.MILLISECONDS);
		assertThat(remaining).isPositive().isLessThanOrEqualTo(MtlsTestSupport.CALL_DEADLINE.toMillis());
		// Past the server's own 15-second deadline, so the test sees the server's
		// answer.
		assertThat(remaining).isGreaterThan(15_000);
	}

	@Test
	void aDeadlineTheCallSetsItselfIsKept() {
		Deadline own = Deadline.after(3, TimeUnit.SECONDS);

		assertThat(intercepted(PresenceGrpc.getHeartbeatMethod(), CallOptions.DEFAULT.withDeadline(own)).getDeadline())
				.isSameAs(own);
	}

	@Test
	void aStreamGetsNoDeadline() {
		assertThat(LockFeedGrpc.getStreamLocksMethod().getType())
				.isEqualTo(MethodDescriptor.MethodType.SERVER_STREAMING);
		assertThat(intercepted(LockFeedGrpc.getStreamLocksMethod(), CallOptions.DEFAULT).getDeadline()).isNull();
	}
}
