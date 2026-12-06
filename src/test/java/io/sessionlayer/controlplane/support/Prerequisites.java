package io.sessionlayer.controlplane.support;

import org.junit.jupiter.api.Assumptions;

/**
 * A test's external prerequisites: a tool on the host, or a process the test
 * starts from it. Outside CI a missing one skips the test, as an assumption
 * does. Under CI, which GitHub Actions marks with {@code CI=true}, it fails the
 * test: a runner image that has lost {@code sshd} must turn the gate red, not
 * let it pass with the test silently not run.
 */
public final class Prerequisites {

	private Prerequisites() {
	}

	public static void require(boolean available, String what) {
		require(available, what, System.getenv("CI"));
	}

	static void require(boolean available, String what, String ci) {
		if (available) {
			return;
		}
		if (requiredUnder(ci)) {
			throw new AssertionError(what + "; CI is set, so this test must run and a missing prerequisite fails it");
		}
		Assumptions.abort(what);
	}

	static boolean requiredUnder(String ci) {
		return ci != null && (ci.equalsIgnoreCase("true") || ci.equals("1"));
	}
}
