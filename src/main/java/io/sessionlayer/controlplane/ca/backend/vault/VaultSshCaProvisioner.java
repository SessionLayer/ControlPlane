package io.sessionlayer.controlplane.ca.backend.vault;

import io.sessionlayer.controlplane.ca.CaBackendCapabilities;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.cert.CertificateProfiles;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.usercert.UserCertKeyIds;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.stereotype.Component;

/**
 * Adopts a CA whose key lives in a Vault or OpenBao SSH secrets engine. It
 * <b>verifies</b> an operator-owned mount and role; it never creates, changes
 * or deletes anything in Vault. The Control Plane's Vault policy therefore
 * needs only {@code read} on {@code <mount>/config/ca} and
 * {@code <mount>/roles/
 * <role>} (plus {@code <mount>/issuer/*} on OpenBao when the role pins an
 * issuer), and {@code update} on {@code <mount>/sign/<role>}.
 *
 * <p>
 * Adoption reads the role first and refuses one that would yield certificates
 * outside the profile for this CA kind, then reads the CA public key the role
 * signs with and pins it in {@code ca_key_material}. From then on that pinned
 * key is what nodes and the user-certificate resolver trust, and what every
 * certificate Vault returns is checked against.
 */
@Component
@ConditionalOnBooleanProperty(name = "sessionlayer.ca.vault.enabled")
public class VaultSshCaProvisioner implements CaKeyProvisioner {

	private static final Logger LOG = LoggerFactory.getLogger(VaultSshCaProvisioner.class);

	private static final Pattern KEY_TYPE_NAME = Pattern.compile("[a-z0-9@.-]{1,64}");

	private static final Pattern ISSUER_ID = Pattern.compile("[0-9a-fA-F-]{1,64}");

	private final VaultSshSignerFactory factory;
	private final UserCertKeyIds keyIds;

	public VaultSshCaProvisioner(VaultSshSignerFactory factory, UserCertKeyIds keyIds) {
		this.factory = factory;
		this.keyIds = keyIds;
	}

	/**
	 * A Vault mount holds the keys of every role on it, and on OpenBao its default
	 * issuer can be moved between them, so the mount is the unit that must never
	 * back two CA kinds. It is named by its full path: a namespace can be given in
	 * the header or as a path prefix, so mount {@code ssh} in namespace {@code ns1}
	 * and mount {@code ns1/ssh} with none are one mount with one key.
	 */
	@Override
	public Optional<String> keyContainer(String keyReference) {
		return Optional.of("Vault mount '"
				+ canonicalMount(factory.namespace(), VaultSshKeyReference.parse(keyReference).mount()) + "'");
	}

	/**
	 * {@code <namespace>/<mount>}. The namespace {@code root} is the root namespace
	 * itself - one cannot be created by that name - so it adds nothing.
	 */
	static String canonicalMount(String namespace, String mount) {
		String prefix = namespace == null ? "" : namespace;
		if (prefix.equals("root")) {
			prefix = "";
		} else if (prefix.startsWith("root/")) {
			prefix = prefix.substring("root/".length());
		}
		return prefix.isEmpty() ? mount : prefix + "/" + mount;
	}

	@Override
	public String backend() {
		return "vault";
	}

	@Override
	public Provisioned provision(Request request) {
		CaBackendCapabilities.validate(backend(), request.algorithm());
		CaKeyType keyType = CaKeyType.fromAlgorithmId(request.algorithm());
		VaultSshKeyReference reference = VaultSshKeyReference.parse(request.keyReference());
		VaultSshEngine engine = factory.engine();

		VaultSshRole role = read(reference, "read the role " + reference.canonical(),
				() -> engine.readRole(reference.mount(), reference.role()));
		requireFit(role, request.caKind(), reference);
		if ("user".equals(request.caKind()) && !keyIds.vault().configured()) {
			throw new KeyRefused("a user-facing CA on Vault needs sessionlayer.ca.vault.user-cert.key-id-pattern:"
					+ " the key id of a certificate a user obtains from Vault is mapped to an identity through it,"
					+ " never taken verbatim");
		}
		String issuer = role.pinnedIssuer();
		String caKeyLine;
		if (issuer == null) {
			caKeyLine = read(reference, "read the CA key of mount " + reference.mount(),
					() -> engine.caPublicKeyLine(reference.mount()));
		} else {
			VaultSshEngine.Issuer pinned = read(reference, "read the role's issuer",
					() -> engine.readIssuer(reference.mount(), issuer));
			if ("user".equals(request.caKind()) && !issuer.equals(pinned.id())) {
				// An issuer NAME can be moved onto another issuer of the mount - such as
				// the session CA's - so only the id pins a user-facing role's key.
				throw new KeyRefused("the Vault role " + reference.canonical() + " names its issuer by name; pin"
						+ " issuer_ref to the issuer's id"
						+ (ISSUER_ID.matcher(pinned.id()).matches() ? " (" + pinned.id() + ")" : "")
						+ ", which cannot be moved to another issuer");
			}
			caKeyLine = pinned.publicKeyLine();
		}
		ECPublicKey caKey = parseCaKey(caKeyLine, keyType, reference);

		CaConfig config = CaConfig.create(request.caName(), request.caKind(), backend(), reference.canonical(),
				request.algorithm(), request.rotationState(), "default");
		CaKeyMaterial material = CaKeyMaterial.createExternal(config.id(), request.caName(), caKey.getEncoded(),
				keyType.keyTypeName(), null);
		return new Provisioned(config, material);
	}

	private static <T> T read(VaultSshKeyReference reference, String what, Supplier<T> call) {
		try {
			return call.get();
		} catch (VaultSshException failed) {
			// Vault's own error text (scrubbed of credentials) goes to the log, where an
			// operator diagnosing the refusal reads it; the API answer stays fixed text.
			LOG.warn("Vault CA adoption of '{}' failed: {}", reference.canonical(), failed.getMessage());
			throw new KeyRefused("could not " + what + " in Vault: " + describe(failed), failed);
		}
	}

	private static String describe(VaultSshException failed) {
		return switch (failed.kind()) {
			case PERMISSION_DENIED -> "permission denied - the Control Plane's Vault policy needs read on"
					+ " <mount>/config/ca and <mount>/roles/<role>, and update on <mount>/sign/<role>";
			case REJECTED ->
				"Vault refused the request (HTTP " + failed.status() + ") - check that the mount and role exist";
			case UNAVAILABLE -> "Vault is sealed or unavailable";
			case UNREACHABLE -> "Vault could not be reached";
			case TIMEOUT -> "Vault did not answer within sessionlayer.ca.vault.timeout";
			case TLS -> "the TLS handshake with Vault failed";
			case SERVER_ERROR -> "Vault failed the request (HTTP " + failed.status() + ")";
			case REDIRECTED -> "Vault answered with a redirect, which is not followed";
			case MALFORMED_RESPONSE -> "the response was not the expected shape";
			case CREDENTIALS_UNAVAILABLE -> "the Vault credential could not be read";
		};
	}

	/**
	 * The role settings that decide the profile of what Vault signs. Each refusal
	 * names the setting to change. The checks differ by CA kind because the kinds
	 * are used differently: the Control Plane signs session (inner-leg user) and
	 * host certificates through the role, while users sign their own certificates
	 * on the user-facing CA's mount and the Control Plane only trusts its key.
	 */
	static void requireFit(VaultSshRole role, String caKind, VaultSshKeyReference reference) {
		String name = "the Vault role " + reference.canonical();
		if (!"ca".equals(role.keyType())) {
			throw new KeyRefused(name + " is not a CA role: set key_type=ca");
		}
		switch (caKind) {
			case "session" -> {
				require(role.allowUserCertificates(), name + " must set allow_user_certificates=true");
				requireControlPlaneSigning(role, name);
				Duration ttl = CertificateProfiles.DEFAULT_TTL;
				require(role.maxTtl().isZero() || role.maxTtl().compareTo(ttl) >= 0,
						name + " has a max_ttl below the " + ttl.toSeconds() + "s inner-leg certificate TTL");
			}
			case "host" -> {
				require(role.allowHostCertificates(), name + " must set allow_host_certificates=true");
				requireControlPlaneSigning(role, name);
			}
			case "user" -> {
				require(role.allowUserCertificates(), name + " must set allow_user_certificates=true");
				// The user-certificate resolver derives the SessionLayer identity from the
				// certificate's key id. A role that lets the requester choose the key id
				// lets anyone who may sign on it claim any identity.
				require(!role.allowUserKeyIds(),
						name + " sets allow_user_key_ids=true, which lets whoever signs"
								+ " on it choose the key id - which the Control Plane maps to an identity - so any user"
								+ " could claim any identity: set allow_user_key_ids=false and derive the key id with"
								+ " key_id_format");
				// The key id must name the principal that signed, or the pattern maps many
				// people to one identity. Vault expands only three placeholders in
				// key_id_format: {{token_display_name}} is the per-principal one;
				// {{role_name}} is the same for every signer and {{public_key_hash}} differs
				// on every certificate.
				String format = role.keyIdFormat();
				require(format.contains("{{token_display_name}}"), name + " must set key_id_format to include"
						+ " {{token_display_name}}, the only per-principal value Vault puts in a key id; without it"
						+ " every signer, or every certificate, gets an id that names no one person");
				require(!format.contains("{{role_name}}") && !format.contains("{{public_key_hash}}"), name
						+ " has a key_id_format with {{role_name}} or {{public_key_hash}}: the first is the same for"
						+ " every signer and the second differs on every certificate, so neither can be part of an"
						+ " identity");
				// Users sign on this role themselves, so no per-signature check binds it to
				// the pinned key. A role floating on the mount's default issuer moves to
				// whichever issuer the default is moved to - the session CA's included.
				require(!role.serverHasIssuers() || role.pinnedIssuer() != null,
						name + " floats on the mount's"
								+ " default issuer, which can be moved to another issuer at any time: pin issuer_ref to"
								+ " the issuer's id");
			}
			default -> throw new KeyRefused("a vault CA can back only the user, session and host kinds");
		}
	}

	private static void requireControlPlaneSigning(VaultSshRole role, String name) {
		require(role.allowUserKeyIds(),
				name + " must set allow_user_key_ids=true: the Control Plane sets each" + " certificate's key id");
		long backdate = role.notBeforeDuration().toSeconds();
		require(backdate >= VaultSshCertificateCheck.MIN_BACKDATE.toSeconds()
				&& backdate <= VaultSshCertificateCheck.MAX_BACKDATE.toSeconds(),
				name + " has not_before_duration=" + backdate + "s; it must be between "
						+ VaultSshCertificateCheck.MIN_BACKDATE.toSeconds() + "s and "
						+ VaultSshCertificateCheck.MAX_BACKDATE.toSeconds() + "s (120s recommended)");
		require(role.defaultExtensions().isEmpty(), name + " must have empty default_extensions: Vault adds them"
				+ " to any request that grants no extension");
		require(role.defaultCriticalOptions().isEmpty(), name + " must have empty default_critical_options");
	}

	private static void require(boolean condition, String refusal) {
		if (!condition) {
			throw new KeyRefused(refusal);
		}
	}

	private static ECPublicKey parseCaKey(String line, CaKeyType keyType, VaultSshKeyReference reference) {
		String[] parts = line.trim().split("\\s+");
		String type = parts.length > 0 && KEY_TYPE_NAME.matcher(parts[0]).matches() ? parts[0] : "unrecognised";
		if (!keyType.keyTypeName().equals(type)) {
			throw new KeyRefused("the CA key that " + reference.canonical() + " signs with is " + type + ", not "
					+ keyType.keyTypeName() + ": generate the mount's CA with key_type=ec key_bits=256");
		}
		try {
			return SshEcdsaPublicKeys.parseAuthorizedKey(line);
		} catch (RuntimeException malformed) {
			throw new KeyRefused("the CA key that " + reference.canonical() + " signs with could not be parsed");
		}
	}
}
