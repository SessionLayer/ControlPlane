package io.sessionlayer.controlplane.groups;

/**
 * Where an IdP group assertion was captured. Each is a validated token from the
 * configured IdP; the value is stored with the snapshot and written to audit.
 *
 * <p>
 * A provisioning feed (SCIM or an IdP-side sync) would be a further source
 * calling {@link GroupSnapshotService#capture}; none exists in this release.
 */
public enum GroupSnapshotSource {

	/**
	 * The ID token from the sign-in on the device-flow verification page, captured
	 * when the IdP returns, before the user approves or denies.
	 */
	DEVICE_FLOW("device_flow"),

	/**
	 * The ID token from a plain sign-in on the Control Plane's own pages. No page
	 * offers one in this release; the value is kept for the column and contract.
	 */
	WEB_LOGIN("web_login"),

	/** A bearer token on the REST API, as the Dashboard sends after its sign-in. */
	REST_BEARER("rest_bearer");

	private final String value;

	GroupSnapshotSource(String value) {
		this.value = value;
	}

	public String value() {
		return value;
	}
}
