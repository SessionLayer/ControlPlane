package io.sessionlayer.controlplane.ca;

import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterialRepository;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeoutException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * CA rotation without fleet downtime, in three operator-driven steps over
 * {@code ca_config.rotation_state} ({@code incoming → active → outgoing →
 * expired}), with the partial-unique active-per-kind and incoming-per-kind
 * indexes as backstops. A rotation stores the new key as {@code incoming},
 * where it is trusted but signs nothing; {@link #promote} makes it
 * {@code active} once the operator has distributed it; {@link #drain} retires
 * the {@code outgoing} key once certificates it signed have expired. The
 * trusted set (what nodes trust via {@code TrustedUserCAKeys}, and clients via
 * {@code @cert-authority}) is every incoming, active and outgoing key;
 * {@code expired} keys drop out of it.
 */
@Service
public class CaRotationService {

	private static final Set<String> TRUSTED_STATES = Set.of("incoming", "active", "outgoing");

	private final CaConfigRepository caConfigs;
	private final CaKeyMaterialRepository caKeyMaterials;
	private final LocalCaFactory localCaFactory;
	private final List<CaKeyProvisioner> provisioners;
	private final TransactionalOperator tx;
	private final Duration provisionTimeout;
	private final CaKeyClaims keyClaims;

	public CaRotationService(CaConfigRepository caConfigs, CaKeyMaterialRepository caKeyMaterials,
			LocalCaFactory localCaFactory, List<CaKeyProvisioner> provisioners, TransactionalOperator tx,
			@Value("${sessionlayer.ca.provision-timeout:PT10S}") Duration provisionTimeout, CaKeyClaims keyClaims) {
		this.caConfigs = caConfigs;
		this.caKeyMaterials = caKeyMaterials;
		this.localCaFactory = localCaFactory;
		this.provisioners = provisioners;
		this.tx = tx;
		this.provisionTimeout = provisionTimeout;
		this.keyClaims = keyClaims;
	}

	/**
	 * No {@link CaKeyProvisioner} is registered for the requested backend: every
	 * key-service provisioner exists only when its {@code sessionlayer.ca.*}
	 * support is enabled. Rotation refuses rather than provisioning anywhere else,
	 * because a CA the operator believes is in a key service must never get a
	 * database key by fallback.
	 */
	public static final class NoProvisionerForBackend extends RuntimeException {
		public NoProvisionerForBackend(String backend) {
			super("'" + backend + "' is not configured on this Control Plane: no CA key provisioner is wired for "
					+ "it in this build. Configure the backend before rotating onto it.");
		}
	}

	/**
	 * A {@link CaKeyProvisioner} did not complete within {@link #provisionTimeout}
	 * ({@code sessionlayer.ca.provision-timeout}). The HTTP client's own
	 * connect/response timeouts are not sufficient alone - a stalled connection
	 * between response headers and body can outlive them, and a provisioner need
	 * not be an HTTP client at all - so this is an independent wall-clock bound
	 * across every backend. Fails closed, naming the key reference rather than
	 * surfacing a bare {@link TimeoutException}.
	 */
	public static final class ProvisionTimedOut extends RuntimeException {
		public ProvisionTimedOut(String backend, String caKind) {
			super("provisioning a '" + backend + "' CA key for the '" + caKind + "' kind did not complete within "
					+ "sessionlayer.ca.provision-timeout; the rotation was refused rather than left waiting on an "
					+ "external service");
		}
	}

	/**
	 * The incoming key is, or once was, a CA of a different kind's key. Each kind
	 * needs its own key because each is trusted by a different party for a
	 * different purpose: nodes trust only the session CA, and a user-facing key
	 * that was also the session key would let every certificate a user can obtain
	 * log in to nodes directly, past the Gateway. Retiring the other CA does not
	 * make the key reusable: a key service keeps signing with it for whoever its
	 * own policy still allows, and certificates it issued earlier stay valid. With
	 * a key service that holds one CA key per mount (Vault), naming the same mount
	 * for two kinds is exactly this.
	 */
	/** The kind has no {@code incoming} CA, so a promote has nothing to move. */
	public static final class NothingToPromote extends RuntimeException {
		public NothingToPromote(String kind) {
			super("no incoming " + kind + " CA to promote");
		}
	}

	public static final class KeyBacksAnotherKind extends RuntimeException {
		public KeyBacksAnotherKind(String kind, String otherKind) {
			super("the incoming key for the '" + kind + "' CA is, or was, the '" + otherKind + "' CA's key; a CA key"
					+ " is never reused for another kind, even after that CA is retired or deleted (for Vault, give"
					+ " every kind its own mount)");
		}

		public KeyBacksAnotherKind(String kind, String otherKind, String container) {
			super("the incoming key for the '" + kind + "' CA is in " + container + ", which holds, or held, the '"
					+ otherKind + "' CA's key; a key container is never reused for another kind, even after that"
					+ " CA is retired or deleted (for Vault, give every kind its own mount)");
		}
	}

	/** A trusted CA key as an authorized-key line, and the backend holding it. */
	public record TrustedCa(String authorizedKey, String backend) {
	}

	public Mono<List<String>> trustedCaKeys(String kind) {
		return trustedCas(kind).map(cas -> cas.stream().map(TrustedCa::authorizedKey).toList());
	}

	public Mono<List<TrustedCa>> trustedCas(String kind) {
		return caConfigs.findByCaKind(kind).filter(c -> TRUSTED_STATES.contains(c.rotationState()))
				.concatMap(config -> caKeyMaterials.findByCaConfigId(config.id())
						.map(material -> new TrustedCa(localCaFactory.publicAuthorizedKey(config, material),
								config.backend())))
				.collectList();
	}

	/**
	 * Runs the {@link CaKeyProvisioner} registered for {@code backend} - selected
	 * by backend id rather than branched on, so a key-service backend is a new
	 * implementation rather than a new case here - off the event loop and bounded
	 * by {@link #provisionTimeout}. Deliberately has <b>no transaction</b>:
	 * provisioning does real network I/O for a key-service backend (the one vault
	 * read at adoption) or CPU-bound keygen for local, but it writes nothing, so it
	 * has no atomicity need with anything else. Holding a database transaction open
	 * across a call to an external service would pin an R2DBC connection on that
	 * service's silence for no reason; a fixed boundedElastic pool is why the call
	 * is off the event loop rather than merely why it is not blocking. Callers
	 * persist the result themselves ({@link #persistIncoming}), inside whatever
	 * transaction they need.
	 */
	public Mono<CaKeyProvisioner.Provisioned> provisionIncoming(String kind, String newName, String backend,
			String keyReference, String algorithm) {
		return Mono
				.fromCallable(() -> provisionerFor(backend)
						.provision(new CaKeyProvisioner.Request(kind, newName, "incoming", keyReference, algorithm)))
				.subscribeOn(Schedulers.boundedElastic()).timeout(provisionTimeout)
				// The kind, not the key reference: nothing maps this exception, so it reaches
				// the framework's default handler and is logged there - and for a key service
				// the reference carries an account identifier. The kind is what an operator
				// needs to know which rotation stalled.
				.onErrorMap(TimeoutException.class, e -> new ProvisionTimedOut(backend, kind));
	}

	public Mono<CaConfig> persistIncoming(CaKeyProvisioner.Provisioned provisioned) {
		Mono<CaConfig> body = claim(provisioned).then(requireNotUsedByAnotherKind(provisioned))
				.then(Mono.defer(() -> caConfigs.save(provisioned.config())))
				.flatMap(saved -> caKeyMaterials.save(provisioned.material()).thenReturn(saved));
		return tx.transactional(body).single();
	}

	/**
	 * Claims the incoming key, and its key container when it has one, for this kind
	 * in {@link CaKeyClaims}, refusing it when another kind claimed either first.
	 * Runs inside the persisting transaction, so a refused or failed adoption
	 * leaves no claim, and a concurrent adoption of the same key or mount for
	 * another kind waits for this one and is then refused.
	 */
	private Mono<Void> claim(CaKeyProvisioner.Provisioned provisioned) {
		CaConfig incoming = provisioned.config();
		String kind = incoming.caKind();
		Mono<Void> key = keyClaims.claim(CaKeyClaims.keyClaim(provisioned.material().publicKey()), kind, incoming.id())
				.flatMap(owner -> owner.equals(kind)
						? Mono.<Void>empty()
						: Mono.error(new KeyBacksAnotherKind(kind, owner)));
		Mono<Void> container = Mono.justOrEmpty(containerOf(incoming))
				.flatMap(name -> keyClaims
						.claim(CaKeyClaims.containerClaim(incoming.backend(), name), kind, incoming.id())
						.flatMap(owner -> owner.equals(kind)
								? Mono.<Void>empty()
								: Mono.error(new KeyBacksAnotherKind(kind, owner, name))));
		// The container first: it is the broader claim and names what to change, and
		// every adoption claims in the same order, so two cannot wait on each other.
		return container.then(key);
	}

	/**
	 * Refuses an incoming key that a CA of another kind uses or used - the same key
	 * bytes, or the same key container (a Vault mount, whose issuers can be swapped
	 * underneath a role) - in <b>any</b> rotation state. This covers rows that
	 * predate their claims; the claims cover rows since deleted.
	 */
	private Mono<Void> requireNotUsedByAnotherKind(CaKeyProvisioner.Provisioned provisioned) {
		CaConfig incoming = provisioned.config();
		String kind = incoming.caKind();
		byte[] publicKey = provisioned.material().publicKey();
		Optional<String> container = containerOf(incoming);
		return caConfigs.findAll().filter(other -> !kind.equals(other.caKind())).concatMap(other -> {
			if (container.isPresent() && other.backend().equals(incoming.backend())
					&& container.equals(containerOf(other))) {
				return Mono.just(new KeyBacksAnotherKind(kind, other.caKind(), container.get()));
			}
			return caKeyMaterials.findByCaConfigId(other.id())
					.filter(material -> Arrays.equals(material.publicKey(), publicKey))
					.map(material -> new KeyBacksAnotherKind(kind, other.caKind()));
		}).next().flatMap(Mono::error);
	}

	private Optional<String> containerOf(CaConfig config) {
		try {
			return provisioners.stream().filter(p -> config.backend().equals(p.backend())).findFirst()
					.flatMap(p -> p.keyContainer(config.keyReference()));
		} catch (RuntimeException unparseable) {
			// A stored reference this build cannot parse names no container it could
			// compare; the key-bytes check still applies.
			return Optional.empty();
		}
	}

	public Mono<CaConfig> beginRotation(String kind, String newName, String backend, String keyReference,
			String algorithm) {
		return provisionIncoming(kind, newName, backend, keyReference, algorithm).flatMap(this::persistIncoming);
	}

	private CaKeyProvisioner provisionerFor(String backend) {
		return provisioners.stream().filter(p -> backend.equals(p.backend())).findFirst()
				.orElseThrow(() -> new NoProvisionerForBackend(backend));
	}

	public Mono<Void> promote(String kind) {
		Mono<Void> body = demote(kind, "active", "outgoing").then(promoteFirst(kind, "incoming", "active"));
		return tx.transactional(body).then();
	}

	public Mono<Void> drain(String kind) {
		Mono<Void> body = caConfigs.findByCaKind(kind).filter(c -> "outgoing".equals(c.rotationState()))
				.concatMap(c -> caConfigs.save(withState(c, "expired"))).then();
		return tx.transactional(body).then();
	}

	/**
	 * Moves one {@code outgoing} CA to {@code expired}. The version check of the
	 * save refuses a row that changed since {@code outgoing} was read.
	 */
	public Mono<CaConfig> drain(CaConfig outgoing) {
		if (!"outgoing".equals(outgoing.rotationState())) {
			return Mono.error(new IllegalStateException("CA " + outgoing.id() + " is not outgoing"));
		}
		return tx.transactional(caConfigs.save(withState(outgoing, "expired")));
	}

	private Mono<Void> demote(String kind, String from, String to) {
		return caConfigs.findByCaKindAndRotationState(kind, from).flatMap(c -> caConfigs.save(withState(c, to))).then();
	}

	private Mono<Void> promoteFirst(String kind, String from, String to) {
		return caConfigs.findByCaKind(kind).filter(c -> from.equals(c.rotationState())).next()
				.switchIfEmpty(Mono.error(new NothingToPromote(kind))).flatMap(c -> caConfigs.save(withState(c, to)))
				.then();
	}

	private static CaConfig withState(CaConfig c, String state) {
		return new CaConfig(c.id(), c.name(), c.caKind(), c.backend(), c.keyReference(), c.algorithm(), state,
				c.origin(), c.version(), c.createdAt(), c.updatedAt());
	}
}
