package io.sessionlayer.controlplane.oidc;

import java.util.List;

/**
 * What a validated token says about the identity's groups, read once by
 * {@link IdTokenValidator#groupsClaim} so every caller agrees on it.
 *
 * <ul>
 * <li>{@link State#ABSENT}: the token has no groups claim. It asserts nothing:
 * the requester chose the token's scopes, so "no claim" never means "no
 * groups".</li>
 * <li>{@link State#MALFORMED}: the claim is present but is neither a string nor
 * an array of strings. Its content cannot be trusted either way, so membership
 * becomes unknown.</li>
 * <li>{@link State#ASSERTED}: the groups, possibly none. A string claim is ONE
 * group name; it is never split.</li>
 * </ul>
 */
public record GroupsClaim(State state, List<String> groups) {

	public enum State {
		ABSENT, MALFORMED, ASSERTED
	}

	private static final GroupsClaim ABSENT = new GroupsClaim(State.ABSENT, List.of());
	private static final GroupsClaim MALFORMED = new GroupsClaim(State.MALFORMED, List.of());

	public GroupsClaim {
		groups = groups == null ? List.of() : List.copyOf(groups);
	}

	public static GroupsClaim absent() {
		return ABSENT;
	}

	public static GroupsClaim malformed() {
		return MALFORMED;
	}

	public static GroupsClaim asserted(List<String> groups) {
		return new GroupsClaim(State.ASSERTED, groups);
	}
}
